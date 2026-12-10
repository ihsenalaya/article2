#!/usr/bin/env python3
"""Translate the paced pilot measurement window to the four Azure monotonic clocks."""
import argparse
import json
from pathlib import Path

from bootstrap_pilot import CONTROL, PILOT, WORKERS

NS = 1_000_000_000


def workload_window(manifest):
    profiles = set()
    for item in manifest["items"]:
        container, = item["spec"]["containers"]
        args = dict(arg[2:].split("=", maxsplit=1) for arg in container["args"] if "=" in arg)
        profiles.add((item["metadata"]["namespace"], item["spec"]["nodeName"],
                      int(args["start-monotonic-ns"]), args["stabilization"], args["duration"]))
    run_id, active, start, stabilization, duration = profiles.pop()
    if profiles or active not in WORKERS or (stabilization, duration) != ("60s", "180s"):
        raise ValueError("The live workload manifest must identify one campaign worker and the formal-sized window")
    return run_id, active, start + 60 * NS, start + 240 * NS


def clock_plan(manifest, calibration, components):
    run_id, active, begin, end = workload_window(manifest)
    if calibration["reference"] != PILOT or set(calibration["nodes"]) != {CONTROL, *WORKERS}:
        raise ValueError("The clock replay must cover the three peer VMs relative to the pilot VM")
    offset = {PILOT: (0, 0)}
    for name, row in calibration["nodes"].items():
        value = row["monotonic_ns"]
        lower, upper = value["lower"], value["upper"]
        if upper < lower or value["usable_exchanges"] < 1:
            raise ValueError(f"{name}: no usable monotonic bound")
        offset[name] = lower, upper
    local_lo, local_hi = offset[active]
    second, = set(WORKERS) - {active}
    names = {"active-worker": active, "second-worker": second, "control-plane": CONTROL, "pilot": PILOT}
    if set(components) != set(names):
        raise ValueError("Supply the inspected cgroup inventory for each role")
    nodes = {}
    for role, name in names.items():
        low, high = offset[name]
        interval = [0, 0] if name == active else [low - local_hi, high - local_lo]
        nodes[role] = {"name": name, "transport": "ssh", "monotonic_offset_interval_ns": interval,
                       "components": components[role]}
    return {
        "run_id": run_id,
        "scope": "Azure paced pilot guest and component resources",
        "reference_clock_node": active,
        "offset_scope": "private-network calibration snapshot for the same VM boots",
        "measurement_begin_reference_ns": begin,
        "measurement_end_reference_ns": end,
        "nodes": nodes,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workloads", type=Path, required=True, help="effective paced workload manifest")
    parser.add_argument("--clock-summary", type=Path, required=True, help="private probe replay from the same VM boots")
    parser.add_argument("--components", type=Path, required=True, help="cgroup paths and IDs keyed by node role")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    plan = clock_plan(*(json.loads(path.read_text()) for path in (args.workloads, args.clock_summary, args.components)))
    with args.out.open("x") as stream:
        json.dump(plan, stream, indent=2)
        stream.write("\n")


if __name__ == "__main__":
    main()
