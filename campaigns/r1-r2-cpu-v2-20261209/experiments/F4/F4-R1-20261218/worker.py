"""Read-only LEGACY worker sampler. Run in the host PID, time and cgroup namespaces."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

import profile_read as profile

ROOT = Path("/")
NS = 1_000_000_000
COUNTERS = ("generated", "emitted", "dropped", "lsm_hook_entered")
CRI = ("crictl", "--runtime-endpoint", "unix:///run/containerd/containerd.sock")


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def now():
    return time.clock_gettime_ns(time.CLOCK_MONOTONIC)


def stamp():
    t0 = now()
    utc = time.time_ns()
    return dict(mono_ns=t0, utc_ns=utc, read_ns=[t0, now()], clock="CLOCK_MONOTONIC",
                node=profile.read(ROOT / "proc/sys/kernel/hostname"),
                boot_id=profile.read(ROOT / "proc/sys/kernel/random/boot_id"))


def origin(args):
    return dict(stamp(), session=args.session, attempt=args.attempt, namespace=args.namespace)


def emit(**row):
    print(json.dumps(row, separators=(",", ":"), allow_nan=False), flush=True)


def command(*args):
    out = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, timeout=7, check=True)
    return json.loads(out.stdout)


def number(x):
    if type(x) is list:
        require(x, "empty encoded number")
        return int.from_bytes(bytes(number(v) for v in x), "little")
    if type(x) is str:
        x = int(x, 0)
    require(type(x) is int and 0 <= x < (1 << 64), "bad BPF value")
    return x


def decode(raw):
    per_cpu = {}
    for item in raw:
        row = item.get("formatted", item)
        key = number(row["key"])
        require(key < len(COUNTERS) and COUNTERS[key] not in per_cpu, "invalid BPF key")
        values = {}
        for index, cell in enumerate(row["values"]):
            cpu = number(cell.get("cpu", index))
            require(cpu not in values, "duplicate CPU")
            values[cpu] = number(cell["value"])
        require(set(values) == set(range(8)), "missing CPU in BPF map")
        per_cpu[COUNTERS[key]] = values
    require(len(per_cpu) == len(COUNTERS), "missing BPF counter")
    return {name: sum(values.values()) for name, values in per_cpu.items()}, per_cpu


def counter_map():
    maps = [m for m in command("/usr/sbin/bpftool", "-j", "map", "show")
            if m.get("name") == "event_counters"]
    require(len(maps) == 1 and maps[0]["type"] == "percpu_array" and
            maps[0]["max_entries"] == 4, "ambiguous counter map")
    return str(number(maps[0]["id"]))


def counters(args, expected=None):
    row = origin(args)
    map_id = counter_map()
    require(expected is None or expected == map_id, "counter map changed")
    t0 = now()
    raw = command("/usr/sbin/bpftool", "-j", "map", "dump", "id", map_id)
    row["read_ns"] = [t0, now()]
    totals, per_cpu = decode(raw)
    return dict(row, map_id=map_id, per_cpu=per_cpu, raw=raw, **totals)


def photo(session, phase, attempt, seq):
    row = profile.snapshot(ROOT, session, phase, attempt, seq, now)
    # Omit names of unrelated host units and user sessions from exported paths.
    for task in row["tasks"]:
        group = task["cgroup"]
        if group != "/init.scope" and not group.startswith("/kubepods.slice/"):
            task["cgroup"] = "/redacted/" + hashlib.sha256(group.encode()).hexdigest()
    return row


def owns(pid, map_id):
    for fd in (ROOT / "proc" / str(pid) / "fdinfo").iterdir():
        try:
            if any(line.startswith("map_id:") and line.split()[1] == map_id
                   for line in fd.read_text().splitlines()):
                return True
        except (FileNotFoundError, ProcessLookupError):
            continue
    return False


def leader(task):
    return {key: task[key] for key in ("pid", "start_ticks", "cgroup")}


def find_agent(sample, map_id):
    owners = []
    for task in sample["tasks"]:
        if task["pid"] != task["tid"] or not task["cgroup"].startswith("/kubepods.slice/"):
            continue
        try:
            if owns(task["pid"], map_id):
                owners.append(leader(task))
        except (FileNotFoundError, ProcessLookupError):
            continue
    require(len(owners) == 1, "expected one Pod process holding counter map")
    return owners[0]


def containers(namespace):
    start = now()
    reply = command(*CRI, "ps", "-a", "-o", "json")
    stop = now()
    result = []
    for c in reply["containers"]:
        labels = c.get("labels") or {}
        if labels.get("io.kubernetes.pod.namespace") != namespace:
            continue
        name = c["metadata"]["name"]
        if name != "workload":
            continue
        uid, cid = labels["io.kubernetes.pod.uid"], c["id"]
        require(re.fullmatch(r"[a-f0-9-]{36}", uid) and re.fullmatch(r"[a-f0-9]{64}", cid),
                "bad CRI identity")
        result.append(dict(uid=uid, cid=cid, state=c["state"], attempt=c["metadata"].get("attempt", 0)))
    return [start, stop], result


def processes(items, sample):
    by_cid = {item["cid"]: item for item in items}
    require(len(items) == len(by_cid), "repeated CRI identity")
    found, changed = {}, []
    for task in sample["tasks"]:
        if task["tid"] != task["pid"]:
            continue
        group = task["cgroup"]
        match = re.search(r"/cri-containerd-([a-f0-9]{64})\.scope$", group)
        if not match or match[1] not in by_cid:
            continue
        cid = match[1]
        uid = by_cid[cid]["uid"]
        require("pod" + uid.replace("-", "_") + ".slice/" in group, "UID to cgroup mismatch")
        proc = ROOT / "proc" / str(task["pid"])
        start = now()
        try:
            ticks = task["start_ticks"]
            require(profile.identity(proc) == (ticks, False, False), "process changed")
            cmd = (proc / "cmdline").read_bytes().rstrip(b"\0").split(b"\0")
            if len(cmd) != 2 or cmd[0].split(b"/")[-1] != b"sleep" or cmd[1] != b"3600":
                changed.append(dict(cid=cid, reason="different_command"))
                continue
            require(profile.read(proc / "cgroup") == "0::" + group, "cgroup moved")
            require(profile.identity(proc) == (ticks, False, False), "process changed")
        except (FileNotFoundError, ProcessLookupError, ValueError):
            changed.append(dict(cid=cid, reason="transition"))
            continue
        require(cid not in found, "more than one sleep process in container")
        found[cid] = dict(leader(task), uid=uid, cid=cid, read_ns=[start, now()])
    return list(found.values()), changed


def inventory(args, seq):
    meta = origin(args)
    interval, items = containers(args.namespace)
    sample = photo(args.session, "during", args.attempt, seq)
    procs, changed = processes(items, sample)
    meta["read_ns"] = [interval[0], now()]
    return sample, dict(meta, cri_ns=interval, containers=items, processes=procs, changed=changed)


def watch(args):
    stop = Path(args.stop)
    require(stop.is_absolute() and not stop.exists(), "need fresh absolute stop path")
    seq = args.seq
    before = photo(args.session, "before", args.attempt, seq)
    emit(kind="profile", sample=before)
    pre = counters(args)
    agent = find_agent(before, pre["map_id"])
    emit(kind="counters", phase="before", data=pre, agent=agent)
    left = now()
    next_due = left
    apps, seen = {}, set()
    final = False
    while True:
        seq += 1
        sample, inv = inventory(args, seq)
        emit(kind="profile", sample=sample)
        emit(kind="inventory", **inv)
        for c in inv["containers"]:
            if c["state"] in ("CONTAINER_RUNNING", "CONTAINER_EXITED"):
                seen.add(c["cid"])
        for p in inv["processes"]:
            key = p["cid"]
            base = leader(p)
            base.update(uid=p["uid"], cid=key)
            if key not in apps:
                apps[key] = dict(base, observed_ns=list(sample["read_ns"]))
            require(all(apps[key][k] == v for k, v in base.items()), "process changed within CID")
            apps[key]["observed_ns"][1] = sample["read_ns"][1]
        if seq == args.seq + 1:
            emit(kind="ready", **origin(args), window_ns=[left, None], agent=agent)
        if final:
            break
        next_due += 4 * NS
        while not stop.exists() and now() < next_due:
            require(now() - left < args.timeout * NS, "watch timeout")
            time.sleep(0.1)
        final = stop.exists()
        require(now() - left < args.timeout * NS, "watch timeout")
    right = now()
    seq += 1
    after = photo(args.session, "after", args.attempt, seq)
    emit(kind="profile", sample=after)
    post = counters(args, pre["map_id"])
    emit(kind="counters", phase="after", data=post)
    require(find_agent(after, post["map_id"]) == agent, "agent changed")
    emit(kind="closed", **origin(args), window_ns=[left, right], next_seq=seq+1,
         agent=agent, applications=list(apps.values()), unobserved_cids=sorted(seen - apps.keys()),
         process_ledger_complete=seen <= apps.keys())


def roster(raw):
    rows = raw["uids"] if isinstance(raw, dict) else raw
    require(type(rows) is list and len(rows) in (4, 10, 100), "expected 4, 10 or 100 UIDs")
    uids = {}
    for entry in rows:
        uid = entry["uid"] if type(entry) is dict else entry
        cid = entry.get("cid") if type(entry) is dict else None
        if cid:
            cid = cid.removeprefix("containerd://")
            require(re.fullmatch(r"[a-f0-9]{64}", cid), "invalid expected CID")
        require(re.fullmatch(r"[a-f0-9-]{36}", uid) and uid not in uids, "invalid or repeated UID")
        uids[uid] = cid
    return uids


def lifecycles(args, uids, trial_start, first, last):
    rows = []
    for endpoint in (first, last):
        for item in endpoint["containers"]:
            require(item["uid"] in uids, "foreign container in namespace")
    for uid, expected in uids.items():
        a, b = ([p for p in ep["processes"] if p["uid"] == uid] for ep in (first, last))
        cids = {c["cid"] for ep in (first, last) for c in ep["containers"] if c["uid"] == uid}
        item = dict(attempt=args.attempt, node=first["node"], boot_id=first["boot_id"], uid=uid,
                    observed_ns=[trial_start, last["read_ns"][1]], complete=False, spans=[])
        if len(a) == len(b) == len(cids) == 1 and leader(a[0]) == leader(b[0]) and (
                a[0]["cid"] == b[0]["cid"] and (not expected or a[0]["cid"] == expected)):
            item.update(complete=True, spans=[dict(cid=a[0]["cid"], start_ns=[trial_start, a[0]["read_ns"][1]],
                                                 end_ns=b[0]["read_ns"], end_kind="observed_running")])
        else:
            item["reason"] = "reconcile_watch_and_cri_history"
        rows.append(item)
    return rows


def hold(args, raw):
    uids = roster(raw)
    _, first = inventory(args, 0)
    trial_start = raw.get("trial_start_ns") if type(raw) is dict else None
    if trial_start is None:
        trial_start = first["read_ns"][0]
    require(type(trial_start) is int and 0 <= trial_start <= first["read_ns"][0], "invalid trial origin")
    emit(kind="endpoint", phase="before", **first)
    pre = counters(args)
    planned = now()
    left = planned + NS // 4
    right = left + 40 * NS
    emit(kind="planned", **origin(args), before=pre, planned_ns=planned, window_ns=[left, right])
    while now() < right:
        time.sleep(max(0, right-now())/NS)
    post = counters(args, pre["map_id"])
    _, last = inventory(args, 1)
    emit(kind="endpoint", phase="after", **last)
    require(first["boot_id"] == last["boot_id"] and first["node"] == last["node"], "host changed")
    rows = lifecycles(args, uids, trial_start, first, last)
    emit(kind="held", **origin(args), window_ns=[left, right], planned_ns=planned,
         before=pre, after=post, lifecycles=rows, confirmed=sum(r["complete"] for r in rows))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    sub.add_parser("stamp")
    p = sub.add_parser("photo")
    p.add_argument("session")
    p.add_argument("phase", choices=("baseline", "restored"))
    p.add_argument("seq", type=int)
    for action in ("watch", "hold"):
        p = sub.add_parser(action)
        p.add_argument("session")
        p.add_argument("attempt")
        p.add_argument("namespace")
        if action == "watch":
            p.add_argument("seq", type=int)
            p.add_argument("stop")
            p.add_argument("--timeout", type=int, default=900)
    args = parser.parse_args()
    try:
        if args.action == "stamp":
            emit(**stamp())
        elif args.action == "photo":
            emit(**photo(args.session, args.phase, None, args.seq))
        elif args.action == "watch":
            watch(args)
        else:
            hold(args, json.loads(sys.stdin.readline()))
    except (OSError, KeyError, ValueError, TypeError, IndexError, StopIteration, subprocess.SubprocessError) as error:
        emit(kind="error", action=args.action, reason=str(error)[:200], category=type(error).__name__)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
