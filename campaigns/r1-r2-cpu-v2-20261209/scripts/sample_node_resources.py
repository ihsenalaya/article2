#!/usr/bin/env python3
"""Sample guest-wide and selected cgroup CPU and memory on one Linux VM."""
import argparse
from contextlib import nullcontext
import json
import os
from pathlib import Path
import socket
import sys
import time

from sample_cgroup import ROOT, sample

CPU_FIELDS = ("user", "nice", "system", "idle", "iowait", "irq", "softirq", "steal", "guest", "guest_nice")
MEMORY_FIELDS = {"MemTotal", "MemAvailable", "MemFree", "Buffers", "Cached", "SwapTotal", "SwapFree"}
NANOSECONDS = 1_000_000_000


def host_counters():
    prefix, *ticks = Path("/proc/stat").read_text().splitlines()[0].split()
    if prefix != "cpu" or len(ticks) < len(CPU_FIELDS):
        raise ValueError("The aggregate CPU counters are unavailable")
    memory = {}
    for line in Path("/proc/meminfo").read_text().splitlines():
        field, value = line.split(":", 1)
        if field in MEMORY_FIELDS:
            magnitude, unit = value.split()
            if unit != "kB":
                raise ValueError(f"{field} has an unexpected unit")
            memory[field] = int(magnitude) * 1024
    if memory.keys() != MEMORY_FIELDS:
        raise ValueError("The required guest memory gauges are unavailable")
    return dict(zip(CPU_FIELDS, map(int, ticks))), memory


def cgroups(specification):
    entries = json.loads(specification.read_text()) if specification else {}
    groups = {}
    for label, entry in entries.items():
        path = (ROOT / entry["path"].lstrip("/")).resolve(strict=True)
        if not path.is_relative_to(ROOT) or path.stat().st_ino != entry["id"]:
            raise ValueError(f"{label}: cgroup identity differs from the requested group")
        groups[label] = (path, entry["id"])
    return groups


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--node-role", required=True,
                        choices=("active-worker", "second-worker", "control-plane", "pilot"))
    parser.add_argument("--begin-monotonic-ns", type=int, required=True)
    parser.add_argument("--end-monotonic-ns", type=int, required=True)
    parser.add_argument("--cgroups", type=Path, help='JSON map of component names to {"path": ..., "id": ...}')
    parser.add_argument("--out", type=Path, required=True, help="new JSONL file or - for standard output")
    args = parser.parse_args()
    if not time.monotonic_ns() < args.begin_monotonic_ns < args.end_monotonic_ns:
        parser.error("requires a future start and an end on the local monotonic clock")
    groups = cgroups(args.cgroups)
    host = socket.gethostname()
    tick_rate = os.sysconf("SC_CLK_TCK")
    deadline = args.begin_monotonic_ns
    output_stream = nullcontext(sys.stdout) if args.out == Path("-") else args.out.open("x", encoding="utf-8")
    with output_stream as output:
        while True:
            time.sleep(max(0, deadline - time.monotonic_ns()) / NANOSECONDS)
            begin = time.monotonic_ns()
            utc = time.time_ns()
            ticks, memory = host_counters()
            components = {}
            for label, (path, identity) in groups.items():
                started = time.monotonic_ns()
                try:
                    inode = path.stat().st_ino
                except FileNotFoundError:
                    inode = None
                if inode == identity:
                    values, unavailable = sample(path)
                else:
                    values, unavailable = {}, {"cgroup": "missing_or_replaced"}
                components[label] = {
                    "path": str(path), "expected_id": identity, "observed_id": inode,
                    "begin_monotonic_ns": started, "end_monotonic_ns": time.monotonic_ns(),
                    "values": values, "unavailable": unavailable,
                }
            output.write(json.dumps({
                "run_id": args.run_id, "node": host, "node_role": args.node_role,
                "scheduled_monotonic_ns": deadline, "sample_begin_monotonic_ns": begin,
                "sample_end_monotonic_ns": time.monotonic_ns(), "sample_begin_realtime_ns": utc,
                "ticks_per_second": tick_rate, "cpu_ticks": ticks, "memory_bytes": memory,
                "cgroups": components,
            }) + "\n")
            output.flush()
            if deadline == args.end_monotonic_ns:
                break
            now = time.monotonic_ns()
            next_tick = 1 + max(deadline, now) // NANOSECONDS
            deadline = min(args.end_monotonic_ns, next_tick * NANOSECONDS)


if __name__ == "__main__":
    main()
