#!/usr/bin/env python3
"""Sample an existing cgroup v2 on its own node without changing limits."""
import argparse
import datetime
import json
from pathlib import Path
import socket
import time

ROOT = Path("/sys/fs/cgroup")
COUNTERS = ("cpu.stat", "memory.events")
GAUGES = ("memory.current", "memory.peak")


def sample(directory):
    values = {}
    unavailable = {}
    for name in (*COUNTERS, *GAUGES):
        try:
            raw = (directory/name).read_text()
            if name in COUNTERS:
                values[name] = {key: int(count) for key, count in (line.split() for line in raw.splitlines())}
            else:
                values[name] = int(raw.strip())
        except (OSError, ValueError) as error:
            values[name] = None
            unavailable[name] = type(error).__name__
    return values, unavailable


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cgroup", type=Path, required=True, help="existing path under /sys/fs/cgroup")
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--role", required=True)
    parser.add_argument("--duration", required=True, type=float)
    parser.add_argument("--interval", default=1, type=float)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    directory = args.cgroup.resolve(strict=True)
    if not directory.is_relative_to(ROOT.resolve()) or not (ROOT/"cgroup.controllers").is_file():
        parser.error("requires a path under the local cgroup v2 mount")
    if not 0 < args.interval <= args.duration:
        parser.error("duration and interval must be positive, with interval <= duration")
    start = time.monotonic()
    stop = start + args.duration
    count = 0
    with args.out.open("x", encoding="utf-8") as output:
        while True:
            sample_start = time.monotonic_ns()
            utc = datetime.datetime.now(datetime.timezone.utc).isoformat()
            values, unavailable = sample(directory)
            output.write(json.dumps({"run_id": args.run_id, "role": args.role, "node": socket.gethostname(),
                                     "cgroup": str(directory), "sample_index": count, "utc": utc,
                                     "sample_start_monotonic_ns": sample_start, "sample_end_monotonic_ns": time.monotonic_ns(),
                                     "values": values, "unavailable": unavailable}) + "\n")
            output.flush()
            count += 1
            if time.monotonic() >= stop:
                break
            next_sample = min(stop, start + count*args.interval)
            time.sleep(max(0, next_sample-time.monotonic()))


if __name__ == "__main__":
    main()
