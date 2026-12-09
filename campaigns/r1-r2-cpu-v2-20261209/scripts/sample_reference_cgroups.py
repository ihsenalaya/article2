#!/usr/bin/env python3
"""Sample the live reference workload cgroups once per second on their worker."""
import argparse
import json
from pathlib import Path
import socket
import time

from sample_cgroup import ROOT, sample


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--identities", required=True, type=Path)
    parser.add_argument("--until-monotonic-ns", required=True, type=int)
    args = parser.parse_args()
    identities = json.loads(args.identities.read_text())
    groups = {}
    for entry in identities.values():
        directory = (ROOT / entry["cgroup"].lstrip("/")).resolve(strict=True)
        if not directory.is_relative_to(ROOT) or directory.stat().st_ino != entry["cgroup_id"]:
            raise ValueError(f"{entry['name']}: cgroup inode did not match the live Pod")
        groups[entry["name"]] = (directory, entry)
    if len(groups) != 10:
        raise ValueError("the reference sampler requires ten observed workload cgroups")

    origin = time.monotonic_ns()
    index = 0
    while True:
        started = time.monotonic_ns()
        for name, (directory, entry) in groups.items():
            values, unavailable = sample(directory)
            print(json.dumps({"node": socket.gethostname(), "pod": name, "pod_uid": entry["uid"],
                              "cgroup_id": entry["cgroup_id"], "sample_index": index,
                              "sample_begin_monotonic_ns": started, "sample_end_monotonic_ns": time.monotonic_ns(),
                              "values": values, "unavailable": unavailable}), flush=True)
        if time.monotonic_ns() >= args.until_monotonic_ns:
            break
        index += 1
        next_sample = min(args.until_monotonic_ns, origin + index * 1_000_000_000)
        time.sleep(max(0, next_sample - time.monotonic_ns()) / 1e9)


if __name__ == "__main__":
    main()
