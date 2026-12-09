#!/usr/bin/env python3
"""Check common inputs and summarize the three descriptive pilot windows."""
import argparse
import csv
import json
import statistics
from pathlib import Path

from run_reference_load import MEASUREMENT, NAMES, RATE

FIELDS = (
    "condition", "pods", "configured_ops_per_second", "measurement_seconds", "scheduled",
    "completed_in_window", "achieved_ops_per_second", "not_started", "errors",
    "finished_after_window", "listener_accepts_in_both_phases_plus_positive_control",
    "workload_cpu_seconds", "workload_cpu_us_per_attempt", "scheduled_batches", "completed_in_window_batches",
    "completed_batch_wall_median_ms", "completed_batch_wall_p95_ms", "completed_batch_wall_p99_ms",
    "minimum_memory_samples_per_pod", "max_pod_memory_mib",
    "sum_throttled_deltas", "candidate_sustained",
)


def inputs(directory, condition):
    raw = directory / "qualification"
    if condition != "reference":
        raw /= condition
    manifest = json.loads((raw / "reference-workloads.json").read_text())["items"]
    knobs = ("--op=", "--mixed-cycle=", "--file-target=", "--network-target=",
             "--offered-ops-per-second=", "--stabilization=", "--duration=")
    profiles = set()
    for pod in manifest:
        container, = pod["spec"]["containers"]
        args = container["args"]
        profile = tuple(next(arg for arg in args if arg.startswith(knob)) for knob in knobs)
        profiles.add((pod["spec"]["nodeName"], container["image"], tuple(container["command"]), profile))
    if {pod["metadata"]["name"] for pod in manifest} != set(NAMES) or len(manifest) != len(NAMES):
        raise ValueError(f"{condition}: the Pod names differ from the workload")
    profile, = profiles
    image_path = directory / "workload-image-input.json"
    if not image_path.is_file():
        image_path = directory / "qualification/reference-image.json"
    image = json.loads(image_path.read_text())
    return profile, image["manifest"], image["config"]


def completed_batch_durations(directory, condition, result):
    raw = directory / "qualification"
    if condition != "reference":
        raw /= condition
    durations = []
    scheduled = len(NAMES) * RATE * MEASUREMENT // 3
    for name in NAMES:
        with (raw / f"reference-{name}.jsonl").open() as stream:
            rows = [row for row in map(json.loads, stream) if row["type"] == "batch" and row["phase"] == "measurement"]
        if ([row["batch_index"] for row in rows] != list(range(scheduled // len(NAMES)))
                or any(row["run_id"] != result["run_id"] or row["role"] != name or row["scheduled_ops"] != 3 for row in rows)):
            raise ValueError(f"{condition} {name}: the batch journal differs from its workload schedule")
        durations.extend(row["elapsed_ns"] / 1e6 for row in rows if row["succeeded_in_window"] == 3)
    return scheduled, durations


def batches(directory, condition, result):
    scheduled, durations = completed_batch_durations(directory, condition, result)
    duration_percentiles = statistics.quantiles(durations, n=100, method="inclusive") if len(durations) > 1 else None
    return {
        "scheduled_batches": scheduled, "completed_in_window_batches": len(durations),
        "completed_batch_wall_median_ms": round(statistics.median(durations), 6) if durations else None,
        "completed_batch_wall_p95_ms": round(duration_percentiles[94], 6) if duration_percentiles else None,
        "completed_batch_wall_p99_ms": round(duration_percentiles[98], 6) if duration_percentiles else None,
    }


def summarize(directory, condition):
    filename = "replay.json" if condition == "reference" else f"{condition}-replay.json"
    result = json.loads((directory / filename).read_text())
    if result["formal"] or not result["valid"] or not result["azure_deallocation_verified"]:
        raise ValueError(f"{condition}: expected a verified descriptive replay")
    phase = result["phases"]["measurement"]
    pods = result["pods"]
    cgroups = list(result.get("sampled_cgroup_resources", {}).values())
    memory_values = [value["max_sampled_memory_bytes"] for value in cgroups if value["max_sampled_memory_bytes"] is not None]
    throttled = [value["throttled_delta_first_to_last_sample"] for value in cgroups]
    cpu = sum(pod["measurement_cpu_seconds"] for pod in pods.values())
    attempted = phase["scheduled"] - phase["not_started"]
    return {
        "condition": condition, "pods": len(pods), "configured_ops_per_second": RATE * len(pods),
        "measurement_seconds": MEASUREMENT, "scheduled": phase["scheduled"],
        "completed_in_window": phase["in_window"], "achieved_ops_per_second": phase["in_window"] / MEASUREMENT,
        "not_started": phase["not_started"], "errors": phase["errors"],
        "finished_after_window": phase["finished_after_window"],
        "listener_accepts_in_both_phases_plus_positive_control": result["listener_accepts_including_positive_check"],
        "workload_cpu_seconds": round(cpu, 6),
        "workload_cpu_us_per_attempt": round(cpu * 1e6 / attempted, 6) if attempted else None,
        **batches(directory, condition, result),
        "minimum_memory_samples_per_pod": min((value["memory_samples"] for value in cgroups), default=None),
        "max_pod_memory_mib": round(max(memory_values) / (1 << 20), 6) if memory_values else None,
        "sum_throttled_deltas": sum(throttled) if len(throttled) == len(pods) and None not in throttled else None,
        "candidate_sustained": result["candidate_sustained"],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", type=Path, required=True)
    parser.add_argument("--protected", type=Path, required=True)
    parser.add_argument("--tetragon", type=Path, help="directory of a verified comparator retry")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    base = inputs(args.reference, "reference")
    rows = [summarize(args.reference, "reference")]
    for condition, source in (("tetragon", args.tetragon or args.protected), ("runtimeguard", args.protected)):
        if (source / f"{condition}-replay.json").is_file():
            if inputs(source, condition) != base:
                raise ValueError(f"{condition}: worker, image or workload arguments differ from the reference")
            rows.append(summarize(source, condition))
        else:
            rows.append({"condition": condition})
    with args.out.open("x", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=FIELDS, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


if __name__ == "__main__":
    main()
