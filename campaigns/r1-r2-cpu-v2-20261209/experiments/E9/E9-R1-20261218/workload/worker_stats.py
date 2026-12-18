#!/usr/bin/env python3
"""Read node and RuntimeGuard CPU, memory and B1 event counters at worker-local boundaries.

Run as root on the worker. Keeps read intervals, per-CPU values and failed reads.
A dump while work is in flight is not a transaction across the four keys.
"""
import argparse
import json
import os
from pathlib import Path
import subprocess
import time

BOOT = Path("/proc/sys/kernel/random/boot_id")
PROC = Path("/proc")
CGROUP = Path("/sys/fs/cgroup")
COUNTERS = ("generated", "emitted", "dropped", "lsm_hook_entered")
NS = 10**9


def check(ok, message):
    if not ok:
        raise ValueError(message)


def bpftool(*args):
    reply = subprocess.run(["/usr/sbin/bpftool", "-j", "map", *args],
                           capture_output=True, timeout=4, check=True)
    return json.loads(reply.stdout)


def number(value):
    if isinstance(value, list):
        return int.from_bytes(bytes(number(b) for b in value), "little")
    if type(value) is str:
        return int(value, 0)
    check(type(value) is int and value >= 0, "invalid counter value")
    return value


def decode(raw):
    """Same counter ordering and little-endian fallback as B1 worker.counters()."""
    per_cpu = {}
    for item in raw:
        entry = item.get("formatted", item)
        key = number(entry["key"])
        check(key in range(len(COUNTERS)) and COUNTERS[key] not in per_cpu, "invalid counter index")
        cpus = {}
        for i, cpu in enumerate(entry["values"]):
            cid = number(cpu.get("cpu", i))
            check(cid not in cpus, "duplicate CPU")
            cpus[cid] = number(cpu["value"])
        check(bool(cpus), "empty per-CPU array")
        per_cpu[COUNTERS[key]] = cpus
    check(set(per_cpu) == set(COUNTERS), "missing counters")
    check(all(set(v) == set(per_cpu["generated"]) for v in per_cpu.values()), "different CPU sets")
    return {k: sum(v.values()) for k, v in per_cpu.items()}, per_cpu


def owns_map(proc, map_id):
    """The daemon retains an FD for its own event_counters array."""
    for entry in (proc / "fdinfo").iterdir():
        try:
            for line in entry.read_text().splitlines():
                if line.startswith("map_id:") and int(line.split()[1]) == map_id:
                    return True
        except FileNotFoundError:
            continue
    return False


def map_owner(map_id, agent_pid):
    procs = [PROC / str(agent_pid)] if agent_pid else PROC.glob("[0-9]*")
    candidates = []
    for proc in procs:
        try:
            if not agent_pid and "agent" not in (proc / "comm").read_text().lower():
                continue
            if owns_map(proc, map_id):
                candidates.append(int(proc.name))
        except (FileNotFoundError, ProcessLookupError):
            continue
    check(len(candidates) == 1, "expected exactly one agent holding the counter map")
    return candidates[0]


def discover(args):
    objects = bpftool("show")
    maps = [m for m in objects if m.get("name") == "event_counters"
            and (args.map_id is None or m["id"] == args.map_id)]
    check(len(maps) == 1, "expected one event_counters map")
    m = maps[0]
    check(m["type"] == "percpu_array" and m["max_entries"] == len(COUNTERS),
          "unexpected counter map type or size")
    pid = map_owner(m["id"], args.agent_pid)
    agent = PROC / str(pid)
    path, = [line[3:] for line in (agent / "cgroup").read_text().splitlines() if line.startswith("0::")]
    check(path.startswith("/") and path != "/" and ".." not in Path(path).parts, "agent cgroup missing")
    cg = CGROUP / path.lstrip("/")
    # Match B1's Pod accounting if the agent is in a systemd Kubernetes Pod.
    pod = next((p for p in cg.parents if p.name.endswith(".slice") and "-pod" in p.name), cg)
    return {"agent_pid": pid, "agent_start_ticks": start_ticks(agent), "agent_group": str(pod),
            "agent_leaf": str(cg), "map_id": m["id"], "boot_id": BOOT.read_text().strip(),
            "clk_tck": os.sysconf("SC_CLK_TCK"), "n_cpu": os.cpu_count(),
            "cpuset": (cg / "cpuset.cpus.effective").read_text().strip()}


def start_ticks(proc):
    return int((proc / "stat").read_text().rsplit(")", 1)[1].split()[19])


def resources(agent_group):
    with (PROC / "stat").open() as f:
        jiffies = list(map(int, f.readline().split()[1:]))
    check(len(jiffies) >= 8, "node jiffies missing")
    mem = {l.split(":")[0]: int(l.split()[1]) for l in (PROC / "meminfo").read_text().splitlines()
           if l.split(":")[0] in ("MemTotal", "MemAvailable")}
    check(len(mem) == 2, "node memory unavailable")
    cg = Path(agent_group)
    cpu = dict(line.split() for line in (cg / "cpu.stat").read_text().splitlines())
    agent = {k: int(cpu[k]) for k in ("usage_usec", "user_usec", "system_usec")}
    agent["mem"] = int((cg / "memory.current").read_text())
    return {"agent": agent, "jiffies": jiffies, "mem_kb": mem}


def sample(identity, phase, second, scheduled_ns):
    row = {**identity, "second": second, "phase": phase, "scheduled_ns": scheduled_ns,
           "mono_ns": time.monotonic_ns(), "utc_ns": time.time_ns(), "errors": []}
    try:
        row.update(resources(identity["agent_group"]))
        check(start_ticks(PROC / str(identity["agent_pid"])) == identity["agent_start_ticks"],
              "agent PID reused")
        check(BOOT.read_text().strip() == identity["boot_id"], "boot changed")
    except (OSError, KeyError, ValueError, IndexError) as e:
        row["errors"].append("resources: " + str(e))
    row["counter_start_ns"] = time.monotonic_ns()
    try:
        values, per_cpu = decode(bpftool("dump", "id", str(identity["map_id"])))
        row.update(counters=values, per_cpu=per_cpu)
    except (OSError, KeyError, ValueError, TypeError, subprocess.SubprocessError) as e:
        row["errors"].append("counters: " + str(e))
    row["end_ns"] = time.monotonic_ns()
    return row


def wait_until(target):
    while True:
        remain = target - time.monotonic_ns()
        if remain <= 0:
            return
        time.sleep(remain / NS)


def collect(args, identity):
    origin = args.start_ns - args.warmup_s * NS
    finish = args.duration_s + args.tail_s
    summary = {"ok": True, "samples": 0, "issues": [], "before": sample(identity, "before", None, None)}
    if summary["before"]["end_ns"] >= origin:
        summary["issues"].append("sampling started too late")
    with args.output.open("x", encoding="ascii") as output:
        for second in range(-args.warmup_s, finish + 1):
            scheduled = args.start_ns + second * NS
            wait_until(scheduled)
            phase = ("warmup" if second < 0 else "measure" if second < args.duration_s else
                     "tail" if second < finish else "end")
            row = sample(identity, phase, second, scheduled)
            output.write(json.dumps(row, separators=(",", ":")) + "\n")
            output.flush()
            if row["errors"] or row["end_ns"] - scheduled >= NS:
                summary["issues"].append(second)
            summary["samples"] += 1
        os.fsync(output.fileno())
    wait_until(args.start_ns + (finish + 2) * NS)
    summary["after"] = sample(identity, "after", None, None)
    if summary["before"]["errors"] or summary["after"]["errors"]:
        summary["issues"].append("invalid outer samples")
    if discover(args) != identity:
        summary["issues"].append("identity changed")
    summary["ok"] = not summary["issues"]
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--agent-pid", type=int)
    parser.add_argument("--map-id", type=int)
    parser.add_argument("--probe", action="store_true", help="print one immediate record and exit")
    parser.add_argument("--start-ns", type=int)
    parser.add_argument("--warmup-s", type=int, default=60)
    parser.add_argument("--duration-s", type=int, default=180)
    parser.add_argument("--tail-s", type=int, default=5)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if not args.probe and (not args.start_ns or not args.output or args.warmup_s < 0
                           or args.duration_s < 1 or args.tail_s < 0):
        parser.error("provide a valid schedule and output file, or --probe")
    identity = discover(args)
    out = sample(identity, "probe", None, None) if args.probe else collect(args, identity)
    print(json.dumps(out, separators=(",", ":")))


if __name__ == "__main__":
    main()
