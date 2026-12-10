#!/usr/bin/env python3
"""Verify the filtered Tetragon export index and locate repeated fixture lines."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path

from replay_protection_observations import identities, lines
from replay_tetragon_fixture_attribution import PODS_FILE


def workload_fixture(line, observed):
    row = json.loads(line)
    event = row.get("process_lsm", {})
    pod = event.get("process", {}).get("pod", {})
    uid = pod.get("uid")
    if event.get("function_name") != "file_open" or uid not in observed:
        return False
    paths = [arg.get("file_arg", {}).get("path", "") for arg in event["args"]]
    if not any(path.startswith("/validation/") and path.endswith("/expected.txt") for path in paths):
        return False
    container, identity = observed[uid]
    if (pod["name"] != identity["name"] or pod["container"]["id"].removeprefix("containerd://") != container
            or row["node_name"] != identity["worker"] or event["process"]["binary"] != "/perf-workload"):
        raise ValueError(f"{identity['name']}: unexpected source of projected-file event")
    return True


def audit(directory):
    index = json.loads((directory / "comparison-tetragon-export-files.json").read_text())
    if not index or len({entry["export_file"] for entry in index}) != len(index):
        raise ValueError("An ordered export inventory with unique filenames is required")
    observed = identities(directory)
    observed_files = Counter()
    results = []
    offset = 0
    archive = directory / PODS_FILE
    stream = lines(archive if archive.is_file() else archive.with_suffix(""))
    for entry in index:
        name = entry["export_file"]
        if entry.get("retained_offset_bytes") != offset:
            raise ValueError(f"{name}: missing or inconsistent retained offset")
        digest = hashlib.sha256()
        ended = offset
        fixture = Counter()
        for _ in range(entry["retained_lines"]):
            line = next(stream, None)
            if line is None or not line.endswith(b"\n"):
                raise ValueError(f"{name}: missing a complete indexed line")
            digest.update(line)
            ended += len(line)
            if workload_fixture(line, observed):
                fixture[hashlib.sha256(line).digest()] += 1
        if ended - offset != entry["retained_bytes"] or digest.hexdigest() != entry["retained_sha256"]:
            raise ValueError(f"{name}: source byte count or digest differs from the export index")
        offset = ended
        observed_files.update(fixture.keys())
        results.append({"export_file": name, "retained_lines": entry["retained_lines"],
                        "workload_fixture_lines": sum(fixture.values()), "distinct_fixture_lines": len(fixture)})
    if next(stream, None) is not None:
        raise ValueError("The export index leaves one or more trailing lines unassigned")
    total = sum(row["workload_fixture_lines"] for row in results)
    per_file_distinct = sum(observed_files.values())
    return {"scope": "byte-identical projected-file records for verified workload identities",
            "export_bytes": offset, "source_files": results, "workload_fixture_lines": total,
            "distinct_fixture_lines": len(observed_files),
            "additional_occurrences_within_a_source_file": total - per_file_distinct,
            "additional_occurrences_across_source_files": per_file_distinct - len(observed_files),
            "distinct_fixture_lines_seen_in_multiple_source_files": sum(count > 1 for count in observed_files.values())}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--record", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    result = audit(args.record / "qualification/tetragon")
    with args.out.open("x", encoding="utf-8") as out:
        json.dump(result, out, indent=2)
        out.write("\n")


if __name__ == "__main__":
    main()
