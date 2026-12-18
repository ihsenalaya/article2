"""Offline eligibility of an existing-worker LEGACY session or replay of B1 receipts."""

import argparse
from collections import Counter
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess

from profile_read import SLICES

WORKER = "runtimeguard-worker-a"
SKU = "Standard_D8s_v7"
MAX_GAP_NS = 10_000_000_000
REVISION = "1e3202b351daf5377fd03a89dc07ac765322ab26"
B1 = "campaigns/r1-r2-cpu-v2-20261209/experiments/B1/B1-R2-20261218-C"


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def whole(value):
    return type(value) is int and value >= 0


def text(value):
    return type(value) is str and value and value.strip() == value


def bounds(pair):
    check(type(pair) is list and len(pair) == 2 and all(map(whole, pair))
          and pair[0] <= pair[1], "invalid worker time bounds")
    return pair


def unique(items):
    result = {}
    for key, value in items:
        check(key not in result, f"duplicate key {key}")
        result[key] = value
    return result


def topology(cpu, restricted):
    mask = "0-1" if restricted else "0-7"
    check(cpu["online"] == "0-7", "eight CPUs must stay online")
    check(cpu["slices"] == {s: mask for s in SLICES}, "effective cgroup masks")
    if "azure_mask" in cpu:
        check(cpu["azure_mask"] == mask, "Azure group affinity")
    if restricted:
        check(cpu["siblings"] == "0-1", "unexpected SMT topology")
    return mask


def allows(mask, limit):
    check(text(mask), "missing thread affinity")
    for group in mask.split(","):
        parts = group.split("-")
        check(len(parts) <= 2 and all(p.isdecimal() for p in parts)
              and 0 <= int(parts[0]) <= int(parts[-1]) <= limit, "thread affinity outside profile")


def proc_id(row):
    check(whole(row["pid"]) and row["pid"] > 0 and whole(row["start_ticks"])
          and text(row["cgroup"]) and row["cgroup"].startswith("/"), "process identity")
    return row["pid"], row["start_ticks"], row["cgroup"]


def snapshot(row, data, attempt, phase, seq):
    check(row["session"] == data["session"] and row["attempt"] == attempt and row["phase"] == phase,
          "session, attempt or phase mismatch")
    check(whole(row["seq"]) and row["seq"] == seq, "gap in profile stream")
    check(row["node"] == WORKER and row["boot_id"] == data["boot_id"]
          and row["clock"] == "CLOCK_MONOTONIC", "wrong worker or clock")
    check(row["initial"] == row["final"], "topology changed during scan")
    cpu = row["initial"]
    restricted = attempt is not None
    mask = topology(cpu, restricted)
    check(cpu["reader_mask"] == mask and cpu["siblings"] == "0-1", "reader mask or SMT topology")
    check(whole(row["kernel_threads"]) and whole(row["exited"]) and
          type(row["vanished"]) is list, "missing task diagnostics")
    tids, leaders = set(), set()
    for task in row["tasks"]:
        key = proc_id(task)
        tid = task["tid"]
        check(whole(tid) and tid > 0 and tid not in tids, "ambiguous task identity")
        tids.add(tid)
        allows(task["mask"], 1 if restricted else 7)
        if task["pid"] == tid:
            leaders.add(key)
    check(any(pid == 1 and group == "/init.scope" for pid, _, group in leaders),
          "missing host PID 1 in init.scope")
    return bounds(row["read_ns"]), leaders


def check_node(api, data, attempt):
    check(api["node"] == WORKER and api["boot_id"] == data["boot_id"] and
          api["attempt"] == attempt and api["session"] == data["session"], "wrong node receipt")
    check(whole(api["max_pods"]) and api["max_pods"] == 110, "active maxPods")
    for key in ("capacity", "allocatable"):
        check(api[key]["cpu"] == "8" and api[key]["pods"] == "110", f"node {key}")
    return bounds(api["read_ns"])


def validate(data, *, acquisition=False):
    check(text(data["session"]) and text(data["boot_id"]) and data["node"] == WORKER
          and data["vm_size"] == SKU, "worker reservation")
    check(type(data["attempts"]) is list and data["attempts"], "no attempts")
    previous = snapshot(data["baseline"], data, None, "baseline", 0)[0]
    seq, results, seen = 1, [], set()
    if acquisition:seq=data["attempts"][0]["samples"][0]["seq"]
    for run in data["attempts"]:
        attempt = run["attempt"]
        check(text(attempt) and attempt not in seen, "missing or repeated attempt")
        seen.add(attempt)
        left, right = bounds(run["window_ns"])
        check(left < right and run["process_ledger_complete"] is True, "window or process ledger")
        pre = check_node(run["api_before"], data, attempt)
        post = check_node(run["api_after"], data, attempt)
        check(previous[1] <= pre[0] and pre[1] <= left < right <= post[0], "node reads outside sequence")
        agent = proc_id(run["agent"])
        check(agent[2].startswith("/kubepods.slice/"), "agent outside expected hierarchy")
        apps, owners = {}, {}
        check(type(run["applications"]) is list, "application ledger")
        for app in run["applications"]:
            key = proc_id(app)
            check(key[2].startswith("/kubepods.slice/") and key != agent and key not in apps
                  and text(app["uid"]), "ambiguous application")
            apps[key] = bounds(app["observed_ns"])
            owners[key] = app["uid"]
        samples = run["samples"]
        check(type(samples) is list and len(samples) >= 3, "missing before/during/after")
        worst, observed, vanished = 0, set(), 0
        for index, row in enumerate(samples):
            phase = "before" if not index else "after" if index == len(samples)-1 else "during"
            pair, leaders = snapshot(row, data, attempt, phase, seq)
            seq += 1
            check(previous[1] <= pair[0], "overlapping or reversed scans")
            if index:
                worst = max(worst, pair[1] - previous[0])
            previous = pair
            check((phase == "before" and pair[1] <= left) or
                  (phase == "during" and left <= pair[0] and pair[1] <= right) or
                  (phase == "after" and right <= pair[0]), "scan outside declared phase")
            check(agent in leaders, "missing agent process")
            for key, (start, stop) in apps.items():
                if start <= pair[0] and pair[1] <= stop:
                    check(key in leaders, "missing live application process")
                    observed.add(key)
            vanished += len(row["vanished"])
        check(worst <= MAX_GAP_NS, "profile sampling gap")
        previous = [previous[0], max(previous[1], post[1])]
        results.append(dict(attempt=attempt, samples=len(samples), max_gap_ns=worst,
                            application_processes=len(apps), observed_processes=len(observed),
                            observed_uids=sorted({owners[k] for k in observed}),
                            unsampled_processes=[dict(uid=owners[k], pid=k[0], start_ticks=k[1])
                                                 for k in sorted(apps.keys() - observed)],
                            vanished_tasks=vanished))
    if acquisition:return dict(status="acquisition_checked", attempts=results)
    restored = snapshot(data["restored"], data, None, "restored", seq)[0]
    check(restored[0] >= previous[1], "premature restoration")
    return dict(status="profile_checked", session=data["session"], cpu_online=8, user_cpus=2,
                user_mask="0-1", max_pods=110, restored=True, attempts=results)


def b1_files(repo, paths):
    """Read pinned local blobs in one batch, without fetching or checking out files."""
    request = "".join(f"{REVISION}:{B1}/{name}\n" for name in paths)
    response = subprocess.run(
        ["git", "--no-optional-locks", "--no-replace-objects", "-C", str(repo), "cat-file", "--batch"],
        input=request.encode(), capture_output=True, check=True,
        env={**os.environ, "GIT_NO_LAZY_FETCH": "1", "GIT_ALLOW_PROTOCOL": ""})
    stream = io.BytesIO(response.stdout)
    files = {}
    for name in paths:
        header = stream.readline().split()
        check(len(header) == 3 and header[1] == b"blob", f"missing local B1 blob {name}")
        files[name] = stream.read(int(header[2]))
        check(stream.read(1) == b"\n", f"truncated B1 blob {name}")
    return files


def replay_b1(repo):
    pilots = [f"calibration/BP-{i:02}" for i in range(1, 6)]
    tries = [f"records/B1-{i:03}" for i in range(1, 46)] + ["records/B1-029-r2"]
    names = ("config.json", "pod-before.json", "pod-after.json")
    files = b1_files(repo, ["reservation.json", "restored.json", "enrolled.json", "restore-check.json"] +
                     [f"{d}/{n}" for d in pilots + tries for n in (*names, "SHA256SUMS")])

    def load(name):
        return json.loads(files[name], object_pairs_hook=unique)

    def verify(cpu):
        topology(cpu, True)
        check(cpu["nproc"] == 2 and cpu["node"] == {"capacity": "8", "allocatable": "8"},
              "B1 CPU profile")

    check(load("reservation.json")["roles"][WORKER] == SKU, "B1 worker")
    enrolled = load("enrolled.json")
    verify(enrolled["bench"]["cpus"])
    check(enrolled["worker"]["boot"] == load("restore-check.json")["clean"]["boot"], "B1 boot")
    masks = Counter()
    for directory in pilots + tries:
        checksums = unique((name, digest) for digest, name in
                           (line.split(None, 1) for line in files[directory+"/SHA256SUMS"].decode().splitlines()))
        for name in names:
            blob = files[f"{directory}/{name}"]
            check(hashlib.sha256(blob).hexdigest() == checksums[name], f"B1 checksum {directory}/{name}")
        cpu = load(directory+"/config.json")["cpus"]
        verify(cpu)
        masks[",".join(cpu["unconfined"])] += 1
        for name in names[1:]:
            check(load(f"{directory}/{name}")["node"] == WORKER, f"B1 placement {directory}")
    cpu = load("restored.json")["cpus"]
    check(cpu["before"] == cpu["after"] and cpu["before"]["nproc"] == 8, "B1 restoration")
    topology(cpu["after"], False)
    return dict(status="historical_profile_only", revision=REVISION, cpu_online=8,
                user_cpus=2, pilots=len(pilots), formal_attempts=len(tries), restored=True,
                observed_mask_sets=dict(masks), max_pods=None)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--b1", type=Path, metavar="LOCAL_REPOSITORY")
    source.add_argument("--session", type=Path, metavar="JSON")
    args = parser.parse_args()
    try:
        result = replay_b1(args.b1) if args.b1 else validate(
            json.loads(args.session.read_bytes(), object_pairs_hook=unique))
    except (OSError, KeyError, TypeError, ValueError, subprocess.CalledProcessError) as error:
        print(json.dumps({"status": "invalid_profile", "reason": str(error)}))
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
