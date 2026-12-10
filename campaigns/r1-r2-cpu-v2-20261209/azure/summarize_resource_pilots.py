#!/usr/bin/env python3
"""Summarize measured guest and component resources in the descriptive Azure pilot conditions."""
import argparse
import csv
import json
from pathlib import Path

from summarize_candidate_load import inputs

ROLES = ("active-worker", "second-worker", "control-plane", "pilot")
GUEST_FIELDS = (
    "condition", "node_role", "node", "cpu_active_seconds", "actual_boundary_seconds",
    "samples", "min_observed_mem_available_bytes", "max_sample_start_delay_ns",
    "start_observation_delay_ns", "end_observation_delay_ns", "in_window_operations", "source",
)
COMPONENT_FIELDS = (
    "condition", "node_role", "node", "component", "cgroup_id", "cpu_usage_delta_usec",
    "throttled_count_delta", "max_observed_memory_current_bytes", "samples_with_cpu_usage",
    "samples_with_memory_current", "samples_with_throttle_count",
)


def rows(reference, protected):
    common = inputs(reference, "reference")
    guests, components = [], []
    for condition, source in (("reference", reference), ("tetragon", protected), ("runtimeguard", protected)):
        directory = source / "qualification"
        replay_name = "replay.json"
        if condition != "reference":
            directory /= condition
            replay_name = f"{condition}-replay.json"
        if not (directory / "node-resources.json").is_file() or not (source / replay_name).is_file():
            continue
        if inputs(source, condition) != common:
            raise ValueError(f"{condition}: the verified workload inputs differ from the reference")
        usage = json.loads((directory / "node-resources.json").read_text())
        replay = json.loads((source / replay_name).read_text())
        if (usage["run_id"] != replay["run_id"] or replay["formal"] or not replay["valid"]
                or not replay["azure_deallocation_verified"] or set(usage["nodes"]) != set(ROLES)):
            raise ValueError(f"{condition}: the run identity, workload replay or resource scope is inconsistent")
        for role in ROLES:
            node = usage["nodes"][role]
            scope = {"condition": condition, "node_role": role, "node": node["node"]}
            guest = {field: node[field] for field in GUEST_FIELDS if field in node}
            guests.append({**scope, **guest,
                           "actual_boundary_seconds": node["elapsed_between_boundary_sample_starts_ns"] / 1e9,
                           "in_window_operations": replay["phases"]["measurement"]["in_window"],
                           "source": str((directory / "node-resources.json").relative_to(source.parent))})
            components.extend({**scope, "component": name, **values} for name, values in node["components"].items())
    return guests, components


def save(path, records, fields):
    with path.open("x", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields, lineterminator="\n")
        writer.writeheader()
        writer.writerows(records)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", type=Path, required=True)
    parser.add_argument("--protected", type=Path, required=True)
    parser.add_argument("--guest-csv", type=Path, required=True)
    parser.add_argument("--component-csv", type=Path, required=True)
    args = parser.parse_args()
    guests, components = rows(args.reference, args.protected)
    save(args.guest_csv, guests, GUEST_FIELDS)
    save(args.component_csv, components, COMPONENT_FIELDS)


if __name__ == "__main__":
    main()
