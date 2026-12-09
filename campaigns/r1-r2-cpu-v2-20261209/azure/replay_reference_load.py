#!/usr/bin/env python3
"""Replay the reference pilot from its retained workload and TCP journals."""
import argparse
from collections import Counter
import csv
import json
from pathlib import Path

from deallocate import EXPECTED
from run_reference_load import MEASUREMENT, NAMES, RATE, reconcile


def summarize_cgroups(path, identities, begin, end):
    selected = {name: [] for name in identities}
    with path.open() as stream:
        for line in stream:
            row = json.loads(line)
            entry = identities[row["pod"]]
            if row["pod_uid"] != entry["uid"] or row["cgroup_id"] != entry["cgroup_id"]:
                raise ValueError(f"{row['pod']}: sample belongs to an unexpected cgroup")
            if begin <= row["sample_begin_monotonic_ns"] < end:
                selected[row["pod"]].append(row)
    result = {}
    for name, rows in selected.items():
        rss = [r["values"]["memory.current"] for r in rows if r["values"]["memory.current"] is not None]
        cpu = [r["values"]["cpu.stat"] for r in rows if r["values"]["cpu.stat"] is not None]
        throttled = [r["nr_throttled"] for r in cpu if "nr_throttled" in r]
        result[name] = {
            "samples": len(rows),
            "memory_samples": len(rss),
            "max_sampled_memory_bytes": max(rss) if rss else None,
            "throttled_delta_first_to_last_sample": throttled[-1] - throttled[0] if len(throttled) > 1 else None,
        }
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--record", type=Path, required=True)
    parser.add_argument("--condition", choices=("reference", "tetragon", "runtimeguard"), default="reference")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--csv", type=Path, required=True)
    parser.add_argument("--classes-csv", type=Path, help="per-phase operation-class totals")
    args = parser.parse_args()
    raw = args.record / "qualification"
    if args.condition != "reference":
        raw /= args.condition
    result = reconcile(raw, args.condition)
    saved = json.loads((raw / "reference-summary.json").read_text())
    if not result["valid"] or result != saved:
        raise ValueError("The reference summary differs from its retained observations")
    states = json.loads((args.record / "final-power-state.json").read_text())
    expected = {(name, sku, "VM deallocated") for name, sku in EXPECTED.items()}
    if {(row["name"], row["size"], row["power"]) for row in states} != expected:
        raise ValueError("Azure did not confirm the expected four deallocations")
    bins = [0] * (MEASUREMENT // 10)
    totals = {}
    for name in NAMES:
        rows = [json.loads(line) for line in (raw / f"reference-{name}.jsonl").read_text().splitlines()]
        for phase_row in (row for row in rows if row["type"] == "phase"):
            for name_class, counts in phase_row["class_counts"].items():
                totals.setdefault((phase_row["phase"], name_class), Counter()).update(counts)
        phase, = (row for row in rows if row["type"] == "phase" and row["phase"] == "measurement")
        begin, end = phase["planned_start_monotonic_ns"], phase["planned_end_monotonic_ns"]
        for row in rows:
            if row["type"] == "attempt" and row["phase"] == "measurement" and not row.get("error"):
                if begin <= row["end_monotonic_ns"] < end:
                    bins[(row["end_monotonic_ns"] - begin) // 10_000_000_000] += 1
    if sum(bins) != result["phases"]["measurement"]["in_window"]:
        raise ValueError("Per-attempt completion timestamps and the reported window totals disagree")
    with args.csv.open("x", newline="") as stream:
        writer = csv.writer(stream, lineterminator="\n")
        writer.writerow(["window_start_s", "window_end_s", "completed_in_window", "completed_ops_per_second",
                         "configured_aggregate_ops_per_second"])
        for index, count in enumerate(bins):
            writer.writerow([10 * index, 10 * (index + 1), count, count / 10, RATE * len(NAMES)])
    if args.classes_csv:
        with args.classes_csv.open("x", newline="") as stream:
            writer = csv.writer(stream, lineterminator="\n")
            writer.writerow(["phase", "operation_class", "attempted", "succeeded", "errors"])
            for (phase_name, operation), counts in sorted(totals.items()):
                writer.writerow([phase_name, operation, counts["attempted"], counts["succeeded"], counts["errors"]])
    result["azure_deallocation_verified"] = True
    cgroups = (args.record if args.condition == "reference" else raw) / "workload-cgroups.jsonl"
    if cgroups.is_file() and cgroups.stat().st_size:
        result["sampled_cgroup_resources"] = summarize_cgroups(cgroups, result["pods"], begin, end)
    with args.out.open("x") as stream:
        json.dump(result, stream, indent=2)
        stream.write("\n")


if __name__ == "__main__":
    main()
