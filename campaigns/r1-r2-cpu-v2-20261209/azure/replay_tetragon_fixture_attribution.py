#!/usr/bin/env python3
"""Associate retained Tetragon fixture events with timed workload reads."""
import argparse
from bisect import bisect_right
from collections import Counter
import csv
from datetime import datetime
import hashlib
import json
from pathlib import Path
import statistics

from replay_protection_observations import identities, lines, rows

MARGINS_NS = (0, 10_000, 50_000, 100_000, 1_000_000, 5_000_000)
PODS_FILE = "comparison-tetragon-events.jsonl.gz"
NS = 1_000_000_000


def epoch_ns(stamp):
    if not stamp.endswith("Z"):
        raise ValueError(f"Expected a UTC timestamp: {stamp}")
    second, _, part = stamp[:-1].partition(".")
    return int(datetime.fromisoformat(second + "+00:00").timestamp()) * NS + int(part.ljust(9, "0"))


def workload_reads(directory, observed):
    attempts, offsets = {}, []
    for _, identity in observed.values():
        name = identity["name"]
        reads = []
        for row in rows(directory / f"reference-{name}.jsonl"):
            if row["role"] != name:
                raise ValueError(f"{name}: inconsistent identity in workload journal")
            if row["type"] == "phase_started":
                offsets.append(epoch_ns(row["started_utc"]) - row["started_monotonic_ns"])
            elif row["type"] == "phase":
                offsets.append(epoch_ns(row["finished_utc"]) - row["finished_monotonic_ns"])
            elif row["type"] == "attempt" and row["class"] == "file":
                if row.get("error") or not row.get("read_sha256") or row["target"] != "/validation/expected.txt":
                    raise ValueError(f"{name}: this attribution requires successful reads of the common fixture")
                reads.append(row)
        for previous, current in zip(reads, reads[1:]):
            if current["start_monotonic_ns"] - previous["end_monotonic_ns"] <= 2 * max(MARGINS_NS):
                raise ValueError(f"{name}: widened attempt windows overlap")
        if not reads or any(r["end_monotonic_ns"] < r["start_monotonic_ns"] for r in reads):
            raise ValueError(f"{name}: missing or invalid attempt windows")
        attempts[name] = reads
    return attempts, offsets


def fixture_events(directory, observed):
    workload = {identity["name"]: Counter() for _, identity in observed.values()}
    controls = Counter()
    control_digests, control_processes = set(), set()
    for line in lines(directory / PODS_FILE):
        row = json.loads(line)
        event = row.get("process_lsm", {})
        if event.get("function_name") != "file_open":
            continue
        paths = [arg.get("file_arg", {}).get("path", "") for arg in event["args"]]
        if not any(path.startswith("/validation/") and path.endswith("/expected.txt") for path in paths):
            continue
        proc = event["process"]
        pod = proc["pod"]
        stamp = epoch_ns(row["time"])
        if pod["uid"] not in observed:
            if pod["name"] != "clock" or proc["binary"] != "/bin/cat":
                raise ValueError("A projected-file event came from an unexpected identity")
            controls[stamp] += 1
            control_digests.add(hashlib.sha256(line).digest())
            control_processes.add(proc["exec_id"])
            continue
        container, identity = observed[pod["uid"]]
        if (pod["name"] != identity["name"] or container != pod["container"]["id"].removeprefix("containerd://")
                or row["node_name"] != identity["worker"] or proc["binary"] != "/perf-workload"):
            raise ValueError(f"{identity['name']}: unexpected source of projected-file event")
        workload[identity["name"]][stamp] += 1
    return workload, {
        "export_lines": sum(controls.values()),
        "distinct_raw_lines": len(control_digests),
        "distinct_process_ids": len(control_processes),
        "distinct_timestamps": len(controls),
        "timestamp_span_ns": max(controls) - min(controls) if controls else None,
    }


def associate(attempts, events, offset, margin):
    output = {}
    unmatched = 0
    for pod, reads in attempts.items():
        starts = [row["start_monotonic_ns"] for row in reads]
        matches = [Counter() for row in reads]
        for utc, count in events[pod].items():
            mono = utc - offset
            index = bisect_right(starts, mono + margin) - 1
            if index < 0 or mono > reads[index]["end_monotonic_ns"] + margin:
                unmatched += count
            else:
                matches[index][mono] += count
        output[pod] = matches
    groups = [len_by_time for matches in output.values() for len_by_time in matches]
    counts = [sum(timestamps.values()) for timestamps in groups]
    return output, {
        "margin_ns": margin,
        "workload_attempts": len(counts),
        "attempt_windows_with_records": sum(count > 0 for count in counts),
        "attempt_windows_with_multiple_records": sum(count > 1 for count in counts),
        "associated_lines": sum(counts),
        "unassociated_lines": unmatched,
        "maximum_lines_in_one_window": max(counts),
        "median_lines_per_attempt_window": statistics.median(counts),
        "associated_distinct_pod_timestamps": sum(len(timestamps) for timestamps in groups),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--record", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--attempts-csv", type=Path, required=True)
    args = parser.parse_args()
    directory = args.record / "qualification/tetragon"
    observed = identities(directory)
    attempts, offsets = workload_reads(directory, observed)
    events, control = fixture_events(directory, observed)
    offset = statistics.median_low(offsets)
    sensitivity = []
    for margin in MARGINS_NS:
        _, summary = associate(attempts, events, offset, margin)
        sensitivity.append(summary)
    selected_margin = 1_000_000
    chosen, _ = associate(attempts, events, offset, selected_margin)
    with args.attempts_csv.open("x", newline="") as out:
        writer = csv.writer(out, lineterminator="\n")
        writer.writerow(("pod", "phase", "batch_index", "start_monotonic_ns", "end_monotonic_ns",
                         "export_lines", "distinct_timestamps", "associated_timestamp_span_ns"))
        for pod, matches in chosen.items():
            for row, stamps in zip(attempts[pod], matches):
                writer.writerow((pod, row["phase"], row["batch_index"], row["start_monotonic_ns"],
                                 row["end_monotonic_ns"], sum(stamps.values()), len(stamps),
                                 max(stamps) - min(stamps) if stamps else None))
    result = {
        "formal": False,
        "export": PODS_FILE,
        "association": "nearest non-overlapping widened attempt window for the same workload UID and container",
        "scope": "descriptive temporal association using Tetragon exported timestamps",
        "worker_realtime_minus_monotonic_ns": {"pairs": len(offsets), "min": min(offsets),
                                               "max": max(offsets), "median_low": offset},
        "pre_window_cat_control": control,
        "attempts_csv_margin_ns": selected_margin,
        "clock_margin_sensitivity": sensitivity,
    }
    with args.out.open("x") as out:
        json.dump(result, out, indent=2)
        out.write("\n")


if __name__ == "__main__":
    main()
