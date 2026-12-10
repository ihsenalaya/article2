#!/usr/bin/env python3
"""Replay guest and component counters from four aligned resource journals."""
import argparse
import json
from pathlib import Path

ROLES = ("active-worker", "second-worker", "control-plane", "pilot")
ACTIVE = ("user", "nice", "system", "irq", "softirq")
NS = 1_000_000_000


def load_journal(path, role, plan):
    rows = [json.loads(line) for line in path.read_text().splitlines()]
    node = plan["nodes"][role]
    lower, upper = node["monotonic_offset_interval_ns"]
    if upper < lower:
        raise ValueError(f"{role}: reversed clock offset interval")
    midpoint = (lower + upper) // 2
    scheduled = [r["scheduled_monotonic_ns"] for r in rows]
    if (len(rows) < 2 or sorted(set(scheduled)) != scheduled
            or scheduled[0] != plan["measurement_begin_reference_ns"] + midpoint
            or scheduled[-1] != plan["measurement_end_reference_ns"] + midpoint):
        raise ValueError(f"{role}: missing or misaligned boundary samples")
    for row in rows:
        if (row["run_id"] != plan["run_id"] or row["node_role"] != role or row["node"] != node["name"]
                or row["ticks_per_second"] != rows[0]["ticks_per_second"]
                or not row["scheduled_monotonic_ns"] <= row["sample_begin_monotonic_ns"]
                <= row["sample_end_monotonic_ns"]):
            raise ValueError(f"{role}: inconsistent journal identity, time or units")
    return rows, midpoint


def component_summary(rows, name):
    observations = [row["cgroups"].get(name, {}) for row in rows]
    ids = {(sample["path"], sample["expected_id"]) for sample in observations if sample}
    if len(ids) != 1:
        raise ValueError(f"{name}: expected cgroup changes within the window")
    usage, memory, throttled = [], [], []
    for sample in observations:
        if not sample or sample.get("observed_id") != sample.get("expected_id"):
            usage.append(None)
            memory.append(None)
            throttled.append(None)
            continue
        values = sample["values"]
        cpu = values.get("cpu.stat") or {}
        usage.append(cpu.get("usage_usec"))
        memory.append(values.get("memory.current"))
        throttled.append(cpu.get("nr_throttled"))

    def delta(series):
        if series[0] is None or series[-1] is None or series[-1] < series[0]:
            return None
        return series[-1] - series[0]

    return {
        "cgroup_id": observations[0].get("expected_id"),
        "cpu_usage_delta_usec": delta(usage),
        "throttled_count_delta": delta(throttled),
        "max_observed_memory_current_bytes": max((value for value in memory if value is not None), default=None),
        "samples_with_cpu_usage": sum(value is not None for value in usage),
        "samples_with_memory_current": sum(value is not None for value in memory),
        "samples_with_throttle_count": sum(value is not None for value in throttled),
    }


def summarize(rows, role, plan, midpoint):
    first, last = rows[0], rows[-1]
    rate = first["ticks_per_second"]
    if rate <= 0 or first["cpu_ticks"].keys() != last["cpu_ticks"].keys():
        raise ValueError(f"{role}: invalid guest CPU counters")
    tick_delta = {field: value - first["cpu_ticks"][field] for field, value in last["cpu_ticks"].items()}
    if any(tick_delta[field] < 0 for field in (*ACTIVE, "idle", "steal")):
        raise ValueError(f"{role}: guest CPU counters reset during measurement")
    lower, upper = plan["nodes"][role]["monotonic_offset_interval_ns"]
    return {
        "node": first["node"],
        "samples": len(rows),
        "clock_offset_interval_ns": [lower, upper],
        "clock_offset_midpoint_ns": midpoint,
        "max_sample_start_delay_ns": max(r["sample_begin_monotonic_ns"] - r["scheduled_monotonic_ns"] for r in rows),
        "start_observation_delay_ns": first["sample_begin_monotonic_ns"] - first["scheduled_monotonic_ns"],
        "end_observation_delay_ns": last["sample_begin_monotonic_ns"] - last["scheduled_monotonic_ns"],
        "max_sample_read_duration_ns": max(r["sample_end_monotonic_ns"] - r["sample_begin_monotonic_ns"] for r in rows),
        "largest_sample_gap_ns": max(b["sample_begin_monotonic_ns"] - a["sample_begin_monotonic_ns"]
                                     for a, b in zip(rows, rows[1:])),
        "elapsed_between_boundary_sample_starts_ns": last["sample_begin_monotonic_ns"] - first["sample_begin_monotonic_ns"],
        "clock_ticks_per_second": rate,
        "cpu_delta_ticks": tick_delta,
        "cpu_active_seconds": sum(tick_delta[field] for field in ACTIVE) / rate,
        "min_observed_mem_available_bytes": min(r["memory_bytes"]["MemAvailable"] for r in rows),
        "components": {name: component_summary(rows, name) for name in sorted(
            {name for row in rows for name in row["cgroups"]})},
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--clock-plan", type=Path, required=True)
    parser.add_argument("--journals", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    plan = json.loads(args.clock_plan.read_text())
    if set(plan["nodes"]) != set(ROLES):
        raise ValueError("The plan must identify the four campaign roles")
    result = {
        "run_id": plan["run_id"],
        "scope": plan["scope"],
        "measurement_seconds_requested": (plan["measurement_end_reference_ns"]
                                          - plan["measurement_begin_reference_ns"]) / NS,
        "guest_active_cpu_seconds_fields": ACTIVE,
        "nodes": {},
    }
    for role in ROLES:
        rows, midpoint = load_journal(args.journals / f"{role}.jsonl", role, plan)
        result["nodes"][role] = summarize(rows, role, plan, midpoint)
    with args.out.open("x") as stream:
        json.dump(result, stream, indent=2)
        stream.write("\n")


if __name__ == "__main__":
    main()
