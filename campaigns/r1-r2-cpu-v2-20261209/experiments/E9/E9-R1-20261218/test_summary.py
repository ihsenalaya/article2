#!/usr/bin/env python3
"""Synthetic clocks, load and counters for offline trial reconciliation."""
import json
import tempfile
import unittest
from pathlib import Path

from summary import NS, resources


def fixture(name="a", index=0, population=1):
    start = (1000 + index * 10000) * NS
    pod = f"probe-{name}"
    plan = dict(population=population, rate=8, start_ns=start, warmup_s=1, duration_s=2, tail_s=1)
    operations = 8 // population
    seconds = []
    for i, phase in enumerate(["warmup", "measure", "measure", "tail"], -1):
        begin = start+i*NS
        seconds.append(dict(second=i, phase=phase, start_ns=begin, end_ns=begin+NS,
                            first_ns=begin+1, last_ns=begin+NS-1, last_return_ns=begin+NS+10,
                            offered=operations, attempted=operations, missed=0, failed=0,
                            close_failed=0, errno_counts={}))
    ready = dict(mono_ns=start-3*NS)
    done = dict(interrupted=False, completed_s=4, mono_ns=start+3*NS,
                attempted=operations*4, failed=0, missed=0, close_failed=0)
    armed = dict(index=index, origin_ns=start-NS, mono_ns=start-NS-1)
    pod_data = dict(plan=dict(plan,index=index), index=index, ready=ready, armed=armed, done=done,
                    seconds=seconds, errors=[])
    load = dict(ok=True, boot_id=name, pods={pod: pod_data})
    plan["pods"] = [dict(index=index, name=pod)]

    def stat(i, phase):
        ticks = i + 10
        outside = phase in ("before", "after")
        counters = dict(generated=12*ticks, emitted=11*ticks, dropped=ticks, lsm_hook_entered=20*ticks)
        t = start+i*NS
        return dict(second=None if outside else i, phase=phase, scheduled_ns=None if outside else t,
                    mono_ns=t+10, counter_start_ns=t+20, end_ns=t+100000, errors=[], boot_id=name,
                    agent_pid=42, agent_start_ticks=30, agent_group="/worker", map_id=12, n_cpu=4,
                    clk_tck=100, cpuset="0-3", jiffies=[100*ticks,0,50*ticks,200*ticks,50*ticks,0,0,0,0,0],
                    mem_kb={"MemTotal": 4*1024, "MemAvailable": 1024},
                    agent=dict(usage_usec=ticks*500000, mem=1024**2), counters=counters,
                    per_cpu={k: {"0": v} for k,v in counters.items()})

    stats = [stat(i, p) for i, p in enumerate(["warmup","measure","measure","tail","end"], -1)]
    summary = dict(ok=True, samples=5, before=stat(-2,"before"), after=stat(5,"after"), issues=[])
    cycles = [dict(end_ns=start+i*NS, duration_ns=(i+2)*10**6, api_calls=i+1) for i in [-1,0,1,2]]
    return {"plan.json": plan, "summary.json": summary, "load.json": load,
            "stats.jsonl": stats, "cycles.jsonl": cycles}


class WorkerTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory(dir=Path(__file__).parent)
        self.addCleanup(work.cleanup)
        self.path = Path(work.name)

    def store(self, records, name="a"):
        for suffix, obj in records.items():
            lines = obj if suffix.endswith("jsonl") else [obj]
            data = "".join(json.dumps(row)+"\n" for row in lines)
            (self.path/(name+"-"+suffix)).write_text(data)

    def test_one_worker(self):
        self.store(fixture())
        metrics, names = resources(self.path, ["a"], 2)
        self.assertEqual(names, {"probe-a"})
        for key, value in dict(offered_ops=16, achieved_ops_s=8, pod_ops_s_mean=8,
                               agent_cycles=2, api_calls_per_cycle=1.5, cycle_ms_mean=2.5,
                               workers_with_cycle_brackets=1, max_last_cycle_gap_ms=1000,
                               node_cpu_cores=1.5, node_busy_fraction=0.375, agent_cpu_cores=0.5,
                               agent_cpu_us_per_op=62500, node_cpu_us_per_op=187500,
                               agent_mem_mib=1, node_mem_mib=3, generated=24, emitted=22,
                               dropped=2, full_abs_counter_residual=0).items():
            self.assertEqual(metrics[key], value, key)
        self.assertLess(metrics["generated_s_low"], 12)
        self.assertGreater(metrics["generated_s_high"], 12)
        self.assertEqual(metrics["lost_fraction"], 2/24)

    def test_split_different_boot_clocks_and_partial_activity(self):
        self.store(fixture("a",0,2))
        second = fixture("b",1,2)
        probe = second["load.json"]["pods"]["probe-b"]
        probe["seconds"][2].update(failed=4, errno_counts={"1":4})
        probe["done"]["failed"] = 4
        self.store(second, "b")
        metrics, names = resources(self.path, ["a","b"], 2)
        self.assertEqual(names, {"probe-a"})
        self.assertEqual(metrics["offered_ops_s"], 8)
        self.assertEqual(metrics["achieved_ops_s"], 6)
        self.assertEqual(metrics["aggregate_ops_s_min"], 4)
        self.assertEqual(metrics["a_achieved_ops_s"], 4)
        self.assertEqual(metrics["b_achieved_ops_s"], 2)
        self.assertEqual(metrics["a_successful_pods_every_second"], 1)
        self.assertEqual(metrics["b_successful_pods_every_second"], 0)
        self.assertEqual(metrics["node_cpu_cores"], 3)
        self.assertEqual(metrics["agent_mem_mib"], 2)
        self.assertEqual(metrics["api_calls"], 6)
        self.assertEqual(metrics["dropped"], 4)

    def test_no_success_is_an_outcome(self):
        raw = fixture()
        probe = raw["load.json"]["pods"]["probe-a"]
        for row in probe["seconds"][1:3]:
            row.update(attempted=0, missed=8, first_ns=0, last_ns=0)
        probe["done"].update(attempted=16, missed=16)
        self.store(raw)
        metrics, names = resources(self.path, ["a"], 2)
        self.assertEqual(names, set())
        self.assertEqual(metrics["achieved_ops_s"], 0)
        self.assertEqual(metrics["missed_ops"], 16)
        self.assertNotIn("agent_cpu_us_per_op", metrics)

    def test_live_counter_read_can_straddle_writes(self):
        raw = fixture()
        sample = raw["stats.jsonl"][3]
        sample["per_cpu"]["emitted"]["0"] -= 1
        sample["counters"]["emitted"] -= 1
        self.store(raw)
        metrics, _ = resources(self.path, ["a"], 2)
        self.assertEqual(metrics["counter_residual"], 1)
        self.assertEqual(metrics["full_counter_residual"], 0)

    def test_partial_cycle_bracketing_remains_visible(self):
        raw = fixture()
        raw["cycles.jsonl"].pop()
        self.store(raw)
        metrics, _ = resources(self.path, ["a"], 2)
        self.assertEqual(metrics["workers_with_cycle_before"], 1)
        self.assertEqual(metrics["workers_with_cycle_after"], 0)
        self.assertEqual(metrics["workers_with_cycle_brackets"], 0)

    def test_invalid_telemetry(self):
        for mutate in (
            lambda f: f["load.json"].update(ok=False),
            lambda f: f["load.json"]["pods"]["probe-a"]["seconds"].pop(),
            lambda f: f["load.json"]["pods"]["probe-a"]["seconds"][2].update(start_ns=1),
            lambda f: f["load.json"]["pods"]["probe-a"]["seconds"][2].update(attempted=3),
            lambda f: f["stats.jsonl"].pop(2),
            lambda f: f["stats.jsonl"][2].update(boot_id="changed"),
            lambda f: f["stats.jsonl"][2].update(agent_pid=123),
            lambda f: f["stats.jsonl"][2]["counters"].update(dropped=1),
            lambda f: f["stats.jsonl"][2].update(end_ns=2000*NS),
            lambda f: f["plan.json"].update(duration_s=120),
            lambda f: f["cycles.jsonl"].clear(),
        ):
            raw = fixture()
            mutate(raw)
            self.store(raw)
            with self.subTest(mutate), self.assertRaises(ValueError):
                resources(self.path, ["a"], 2)


if __name__ == "__main__":
    unittest.main()
