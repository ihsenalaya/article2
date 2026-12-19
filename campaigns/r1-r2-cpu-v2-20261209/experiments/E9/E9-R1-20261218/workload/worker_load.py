#!/usr/bin/env python3
"""E9 node-local load control. Input and output are one JSON object per command."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import time

ROOT = Path("/var/tmp/rg-e9/run")
CRI = Path("/var/log/pods")
BOOT = Path("/proc/sys/kernel/random/boot_id")
FIELDS = ("population", "rate", "start_ns", "warmup_s", "duration_s", "tail_s")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def read(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "r", encoding="utf-8") as source:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_size < 16777216, "invalid " + path.name)
        return source.read()


def unique_file(path, data):
    tmp = path.with_suffix(".pending")
    with tmp.open("x", encoding="ascii") as f:
        f.write(data)
        f.flush()
        os.fchmod(f.fileno(), 0o644)
    os.link(tmp, path)
    tmp.unlink()


def expected(plan, second):
    rate, n, idx = (plan[k] for k in ("rate", "population", "index"))
    offset = (idx - (second + plan["warmup_s"]) * rate) % n
    return max(0, 1 + (rate - 1 - offset) // n)


def validate(record):
    plan, armed, done, rows = (record[k] for k in ("plan", "armed", "done", "seconds"))
    require(armed is not None and plan is not None and done is not None, "unfinished")
    require(record["index"] == armed["index"] == plan["index"], "index mismatch")
    origin = plan["start_ns"] - plan["warmup_s"] * 10**9
    require(armed["origin_ns"] == origin and armed["mono_ns"] <= origin, "late or mismatched arming")
    end = plan["duration_s"] + plan["tail_s"]
    require(not done["interrupted"] and done["completed_s"] == len(rows) == plan["warmup_s"] + end,
            "incomplete second sequence")
    require(done["mono_ns"] >= plan["start_ns"] + end * 10**9, "early finish")
    for s, row in enumerate(rows, -plan["warmup_s"]):
        phase = "warmup" if s < 0 else "measure" if s < plan["duration_s"] else "tail"
        lo = plan["start_ns"] + s * 10**9
        require(row["second"] == s and row["phase"] == phase and row["start_ns"] == lo
                and row["end_ns"] == lo + 10**9, f"invalid second {s}")
        require(row["offered"] == row["attempted"] + row["missed"] == expected(plan, s)
                and 0 <= row["failed"] <= row["attempted"] <= row["offered"]
                and sum(row["errno_counts"].values()) == row["failed"], f"invalid counts {s}")
        if row["attempted"]:
            require(lo <= row["first_ns"] <= row["last_ns"] < lo + 10**9
                    and row["last_return_ns"] >= row["last_ns"], f"invalid call times {s}")
    for key in ("attempted", "failed", "missed", "close_failed"):
        require(done[key] == sum(row[key] for row in rows), "counter mismatch " + key)


def checked_bindings(request, root):
    pods = request["pods"]
    require(type(pods) is list and 0 < len(pods) <= 10000, "invalid pod list")
    result, indices = {}, set()
    for pod in pods:
        name, i = pod["name"], pod["index"]
        require(re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,251}[a-z0-9]|[a-z0-9]", name)
                and name not in result, "invalid or duplicate pod name")
        require(type(i) is int and 0 <= i < 10000 and i not in indices, "invalid or duplicate index")
        path = root / name
        require(path.is_dir() and not path.is_symlink(), "invalid directory " + name)
        indices.add(i)
        result[name] = i
    return result


def planned(request, index):
    plan = {"index": index, **{k: request[k] for k in FIELDS}}
    require(all(type(v) is int for v in plan.values()), "integer parameters required")
    require(0 <= index < plan["population"] <= 10000 and 0 < plan["rate"] <= 1000000,
            "bad population or offered rate")
    require(0 <= plan["warmup_s"] <= 3600 and 1 <= plan["duration_s"] <= 3600 and
            0 <= plan["tail_s"] <= 3600 and 0 < plan["start_ns"] <= 9*10**18, "invalid timing")
    return plan


def telemetry(pod, namespace, name, uid, cri):
    """Only accept complete stdout records of the requested Pod and initial probe container."""
    pod["seconds"] = []
    require(isinstance(namespace, str) and
            re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", namespace), "invalid namespace")
    require(isinstance(uid, str) and
            re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", uid), "invalid UID")
    directory = cri / f"{namespace}_{name}_{uid}"
    container = directory / "probe"
    require(not directory.is_symlink() and not container.is_symlink(), "invalid CRI directory")
    path = container / "0.log"
    raw = read(path)
    require(raw is not None, "missing probe/0.log")
    pod["uid"] = uid
    pod["cri"] = {"path": str(path.relative_to(cri)), "sha256": hashlib.sha256(raw.encode()).hexdigest(),
                  "timestamps": []}
    for i, line in enumerate(raw.splitlines(keepends=True), 1):
        try:
            stamp, stream, tag, prefix, body = line.split(" ", 4)
            require(stream == "stdout" and tag == "F" and line.endswith("\n"), "partial or non-stdout")
            require(re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?(?:Z|[+-]\d\d:\d\d)",
                                 stamp), "invalid CRI timestamp")
            require(pod["done"] is None and prefix in ("E9SECOND", "E9DONE"), "unknown or late record")
            data = json.loads(body)
            require(isinstance(data, dict), "invalid telemetry object")
            if prefix == "E9SECOND":
                pod["seconds"].append(data)
            else:
                pod["done"] = data
            pod["cri"]["timestamps"].append(stamp)
        except ValueError as exc:
            pod["errors"].append({"line": i, "raw": line, "error": str(exc)})
    if any(p.name != "0.log" for p in container.glob("*.log*")):
        pod["errors"].append("probe log rotated or restarted")
    try:
        require(pod["ready"] and pod["ready"].get("version") == 2, "wrong generator version")
        validate(pod)
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        pod["errors"].append(str(exc))
    if pod["errors"]:
        pod["cri"]["raw"] = raw


def run(cmd, request, root=ROOT, cri=CRI):
    roster = checked_bindings(request, root)
    uids = {p["name"]: p.get("uid") for p in request["pods"]}
    result = {"ok": True, "mono_ns": time.monotonic_ns(), "utc_ns": time.time_ns(),
              "boot_id": BOOT.read_text().strip(), "pods": {}}
    if "boot_id" in request:
        require(request["boot_id"] == result["boot_id"], "boot changed")
    if cmd == "prepare":
        plans = {name: planned(request, i) for name, i in roster.items()}
        for name, plan in plans.items():
            path = root / name
            require((path / "ready.json").is_file() and not (path / "stop").exists(), "not ready " + name)
            prev = read(path / "plan.json")
            require(prev is None or json.loads(prev) == plan, "conflicting plan " + name)
        require(request["start_ns"] - request["warmup_s"] * 10**9 > time.monotonic_ns() + 2*10**9,
                "allow over two seconds to arm before warmup")
    for name, index in roster.items():
        path = root / name
        pod = {"index": index, "ready": None, "plan": None, "armed": None, "done": None, "errors": []}
        result["pods"][name] = pod
        try:
            if cmd == "prepare" and not (path / "plan.json").exists():
                unique_file(path / "plan.json", json.dumps(plans[name], separators=(",", ":")) + "\n")
            if cmd == "stop" and not (path / "stop").exists():
                unique_file(path / "stop", "stop\n")
            for key in ("ready", "plan", "armed"):
                raw = read(path / (key + ".json"))
                pod[key] = json.loads(raw) if raw is not None else None
            if cmd != "stop" and (not pod["ready"] or (path / "stop").exists()):
                pod["errors"].append("not ready or stopped")
            if cmd == "collect":
                telemetry(pod, request.get("namespace"), name, uids[name], cri)
        except (OSError, ValueError, KeyError, TypeError) as exc:
            pod["errors"].append(str(exc))
        if pod["errors"]:
            result["ok"] = False
    result["end_ns"] = time.monotonic_ns()
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["ready", "prepare", "collect", "stop"])
    args = parser.parse_args()
    print(json.dumps(run(args.command, json.load(sys.stdin)), separators=(",", ":")))
