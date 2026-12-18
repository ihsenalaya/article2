"""One read-only Linux worker snapshot. See PROFILE.md for the sampling contract."""

import argparse
import json
import sys
import time
from pathlib import Path

SLICES = ("init.scope", "system.slice", "user.slice", "kubepods.slice")
PHASES = ("baseline", "before", "during", "after", "restored")


def read(path):
    return path.read_text(encoding="utf-8").strip()


def affinity(status):
    return next(x.split(":", 1)[1].strip() for x in read(status).splitlines()
                if x.startswith("Cpus_allowed_list:"))


def topology(root):
    cpus = root / "sys/devices/system/cpu"
    cgroups = root / "sys/fs/cgroup"
    return dict(
        online=read(cpus / "online"),
        siblings=read(cpus / "cpu0/topology/thread_siblings_list"),
        slices={name: read(cgroups / name / "cpuset.cpus.effective") for name in SLICES},
        azure_mask=read(cgroups / "azure.slice/cpuset.cpus.effective") if (cgroups / "azure.slice").is_dir() else None,
        reader_mask=affinity(root / "proc/self/status"),
    )


def identity(task):
    # The comm field in /proc/.../stat can itself contain spaces and parentheses.
    fields = (task / "stat").read_bytes().rsplit(b") ", 1)[1].split()
    state, flags, start_ticks = fields[0], int(fields[6]), int(fields[19])
    return start_ticks, bool(flags & 0x00200000), state in (b"Z", b"X")  # PF_KTHREAD


def scan(proc):
    result, vanished = [], []
    kernel, exited = 0, 0
    for process in sorted(p for p in proc.iterdir() if p.name.isdecimal()):
        pid = int(process.name)
        try:
            tasks = sorted((process / "task").iterdir())
        except (FileNotFoundError, ProcessLookupError):
            vanished.append([pid, None])
            continue
        for task in tasks:
            tid = int(task.name)
            try:
                ticks, kthread, dead = identity(task)
                if kthread:
                    kernel += 1
                    continue
                if dead:
                    exited += 1
                    continue
                group = read(task / "cgroup")
                allowed = affinity(task / "status")
                if identity(task) != (ticks, False, False):
                    vanished.append([pid, tid])
                    continue
            except (FileNotFoundError, ProcessLookupError):
                vanished.append([pid, tid])
                continue
            if not group.startswith("0::/") or "\n" in group:
                raise ValueError(f"expected unified cgroup for {pid}/{tid}")
            result.append(dict(pid=pid, tid=tid, start_ticks=ticks, cgroup=group[3:], mask=allowed))
    return dict(tasks=result, vanished=vanished, kernel_threads=kernel, exited=exited)


def snapshot(root, session, phase, attempt, seq, now):
    start = now()
    proc = root / "proc"
    node = read(proc / "sys/kernel/hostname")
    boot_id = read(proc / "sys/kernel/random/boot_id")
    initial = topology(root)
    observations = scan(proc)
    final = topology(root)
    return dict(session=session, attempt=attempt, phase=phase, seq=seq, node=node,
                boot_id=boot_id, clock="CLOCK_MONOTONIC", read_ns=[start, now()],
                initial=initial, final=final, **observations)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--session", required=True)
    parser.add_argument("--phase", choices=PHASES, required=True)
    parser.add_argument("--attempt")
    parser.add_argument("--seq", required=True, type=int)
    args = parser.parse_args()
    if not sys.platform.startswith("linux"):
        parser.error("Linux CLOCK_MONOTONIC required")
    if bool(args.attempt) != (args.phase in ("before", "during", "after")):
        parser.error("--attempt required only for before, during and after")
    try:
        row = snapshot(Path("/"), args.session, args.phase, args.attempt, args.seq,
                       lambda: time.clock_gettime_ns(time.CLOCK_MONOTONIC))
    except (OSError, ValueError, IndexError, StopIteration) as error:
        print(json.dumps({"read_error": type(error).__name__, "detail": str(error)}))
        return 2
    print(json.dumps(row, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
