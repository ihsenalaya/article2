"""Offline F4 qualification. No cluster client or benchmark invocation."""

import hashlib
import json
from pathlib import Path
import re
from uuid import UUID

from f4_metrics import nonfinite, unique, validate
from f4_plan import roster

NS = 1_000_000_000
IMAGE = "ghcr.io/ihsenalaya/runtimeguard-qcpu-perf-workload@sha256:d71e3971b49bb71c363172219173e52fdf46bd74a44d519aa58d6731ff704203"
BINARY = "54ece17f83bae2590c1bdf834c70d2d30b670c6eee01bda24c7ca05e6f8a820e"
AGENT = "ghcr.io/ihsenalaya/runtimeguard-qcpu-agent@sha256:7c0981daffc9958160394b523edbe36492822b2bbaaa590c4483566d311584d6"
SLICES = ("init.scope", "system.slice", "user.slice", "kubepods.slice", "azure.slice")
HOOKS = ("trace_execve", "trace_open", "trace_openat", "trace_connect")
FILES = ("stdout.json", "stderr.txt", "observations.json")
SHA = re.compile("[0-9a-f]{64}")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def uint(value):
    require(type(value) is int and value >= 0, "expected a nonnegative integer")
    return value


def uid(value):
    require(type(value) is str and str(UUID(value)) == value and UUID(value).int, "invalid UID")
    return value


def identifier(value):
    require(type(value) is str and value and value.strip() == value, "missing identifier")
    return value


def read(folder, name):
    path = folder / name
    require(path.is_file() and not path.is_symlink() and path.resolve().parent == folder, "missing or linked " + name)
    return path.read_bytes()


def load(data):
    return json.loads(data, object_pairs_hook=unique, parse_constant=nonfinite)


def receipt(folder, row):
    slot = next((r for r in roster() if r["slot"] == row["slot"]), None)
    require(slot is not None, "unknown slot")
    for k, v in slot.items():
        if k != "order" or k in row:
            require(type(row[k]) is type(v) and row[k] == v, "roster mismatch " + k)
    rec = load(read(folder, "receipt.json"))
    require(rec["schema"] == "f4-v1" and rec["slot"] == slot["slot"], "wrong receipt")
    identifier(rec["attempt"])
    uid(rec["uid"])
    require(rec["kind"] in ("pilot", "formal", "retry"), "unknown attempt kind")
    parent = rec["retry_of"]
    if rec["kind"] == "retry":
        require(parent["slot"] == rec["slot"] and parent["kind"] in ("formal", "retry")
                and parent["status"] == "technical_failure" and identifier(parent["reason"])
                and identifier(parent["attempt"]) != rec["attempt"]
                and (parent["uid"] is None or uid(parent["uid"]) != rec["uid"]),
                "ineligible retry")
    else:
        require(parent is None, "unexpected retry reference")
    hashes = rec["sha256"]
    require(type(hashes) is dict and hashes.keys() == set(FILES), "incomplete manifest")
    files = {f: read(folder, f) for f in FILES}
    for name in FILES:
        require(hashlib.sha256(files[name]).hexdigest() == hashes[name], "integrity " + name)
    return rec, files


def bounds(pair):
    require(type(pair) is list and len(pair) == 2 and uint(pair[0]) <= uint(pair[1]), "time bounds")
    return pair


def profile(sample, phase, row, obs, invocation):
    require(sample["phase"] == phase and sample["boot_id"] == obs["boot_id"]
            and sample["agent_uid"] == obs["agent_uid"] and sample["uid"] == obs["uid"]
            and sample["cid"] == obs["cid"] and uint(sample["cgroup"]) == obs["cgroup"],
            "profile identity")
    offset = sample["clock_offset_ns"]
    require(type(offset) is list and len(offset) == 2 and all(type(n) is int for n in offset)
            and offset[0] <= offset[1], "clock uncertainty")
    mask = row["user_mask"]
    require(sample["online"] == "0-7" and sample["siblings"] == "0-1"
            and sample["slices"] == {s: mask for s in SLICES}, "CPU profile")
    require(sample["agent_mask"] == sample["pod_mask"] == mask
            and uint(sample["outside_mask_threads"]) == 0, "process confinement")
    require(sample["mode"] == "audit" and set(sample["hooks"]) == set(HOOKS)
            and len({uint(i) for i in sample["hooks"].values() if i}) == 4, "audit programs")
    if phase == "during":
        require(sample["generator_mask"] == mask and uint(sample["pid"]) == invocation["pid"]
                and uint(sample["start_ticks"]) == invocation["start_ticks"], "generator identity")
    return bounds(sample["read_ns"])


def binding(s, obs, tracked):
    require(s["lookup_complete"] is True and uint(s["config_map_id"]) > 0, "cgroup lookup")
    entry = s["entry"]
    if not tracked:
        require(entry is None and s["policy"] is None and s["decision_uid"] is None,
                "OFF cgroup is tracked")
        return None
    policy = s["policy"]
    require(policy["target_uid"] == obs["uid"] and policy["mode"] == "audit"
            and policy["decision"] == "active" and identifier(policy["enforcement_ready_at"])
            and uint(policy["generation"]) > 0, "inactive policy")
    require(uint(entry["cgroup"]) == obs["cgroup"] and entry["mode"] == "audit"
            and uint(entry["benchmark_mode"]) == 0 and uint(entry["deny_override"]) == 0
            and entry["policy_matches"] is True, "wrong cgroup configuration")
    return uid(s["decision_uid"]), uid(policy["uid"]), policy["generation"]


def counters(first, last):
    require(uint(first["map_id"]) == uint(last["map_id"]) > 0, "counter map changed")
    for key in ("generated", "emitted", "dropped", "lsm_hook_entered"):
        a, b = first[key], last[key]
        require(type(a) is list and type(b) is list and len(a) == len(b) == 8,
                "eight per-CPU readings required")
        require(all(uint(x) <= uint(y) for x, y in zip(a, b)), "counter reset")
        if key == "lsm_hook_entered":
            require(sum(b) == 0, "unexpected LSM entries")


def reports(obs, policy, last, closed):
    rows = obs["reports"]
    require(type(rows) is list and len(rows) == uint(obs["revisions"])
            and obs["watch_complete"] is True, "incomplete report watch")
    if policy is None:
        require(not rows and obs["report_coverage"] == "not_applicable", "unexpected report in OFF")
        return
    require(closed >= last + 35*NS, "short ON evidence wait")
    seen = set()
    for r in rows:
        digest = r["sha256"]
        require(SHA.fullmatch(digest) and digest not in seen, "duplicate or invalid evidence digest")
        seen.add(digest)
        require(r["uid"] == obs["uid"] and r["node"] == obs["node"]
                and r["policy_uid"] == policy[1] and uint(r["generation"]) == policy[2]
                and r["mode"] == "simulated", "report identity")
        require(type(r["valid"]) is bool and type(r["authorized_and_compliant"]) is bool,
                "missing verifier decision")
    require(obs["report_coverage"] == ("observed" if rows else "observed_absence"), "report coverage")


def verify(obs, row, rec, metrics):
    require(all(obs[k] == rec[k] for k in ("slot", "attempt", "uid")), "mixed attempt")
    require(obs["node"] == row["node"] and obs["vm_size"] == "Standard_D8s_v7"
            and obs["clock"] == "CLOCK_MONOTONIC" and uid(obs["boot_id"]), "worker identity")
    require(obs["image"] == IMAGE and obs["binary_sha256"] == BINARY and obs["agent_image"] == AGENT,
            "unqualified build")
    require(uid(obs["agent_uid"]) != obs["uid"] and uint(obs["agent_restarts"]) == 0 and SHA.fullmatch(obs["cid"])
            and uint(obs["cgroup"]) > 0 and uint(obs["restarts"]) == 0, "container identity")
    require(obs["exclusive"] is True and obs["previous_absent"] is True
            and obs["stream_complete"] is True, "isolation or collection")
    require(type(obs["invocations"]) is list and len(obs["invocations"]) == 1, "one invocation required")
    inv = obs["invocations"][0]
    require(inv["argv"] == row["argv"].split() and inv["target"] == "/bin/true"
            and uint(inv["exit_code"]) == 0 and uint(inv["pid"]) > 0
            and uint(inv["start_ticks"]) > 0 and uint(inv["cgroup"]) == obs["cgroup"],
            "generator invocation")
    start, end = bounds(inv["read_ns"])
    require(0 < metrics["wall_seconds"] * NS <= end-start+1, "generator outside invocation")
    samples = obs["profiles"]
    require(type(samples) is list and len(samples) >= 3, "missing CPU profile")
    previous = uint(obs["ready_ns"])
    for i, sample in enumerate(samples):
        phase = "before" if not i else "after" if i == len(samples)-1 else "during"
        lo, hi = profile(sample, phase, row, obs, inv)
        require(previous <= lo and sample["hooks"] == samples[0]["hooks"], "probe order or hook drift")
        require((phase == "before" and hi <= start) or (phase == "during" and start <= lo <= hi <= end)
                or (phase == "after" and lo >= end), "probe outside phase")
        previous = hi

    tracked = row["observation"] == "ON"
    if not tracked:
        require(start >= obs["ready_ns"] + 3*NS, "short OFF settling time")
    a, b = samples[0], samples[-1]
    ref = binding(a, obs, tracked)
    require(binding(b, obs, tracked) == ref and b["config_map_id"] == a["config_map_id"]
            and obs["tracking_continuous"] is True, "tracking changed")
    counters(a["counters"], b["counters"])
    closed = uint(obs["collected_ns"])
    require(previous <= closed, "collection ended early")
    reports(obs, ref, end, closed)
    cleanup = obs["cleanup"]
    require(cleanup["uid"] == obs["uid"] and uint(cleanup["cgroup"]) == obs["cgroup"]
            and closed <= uint(cleanup["requested_ns"]) <= uint(cleanup["checked_ns"])
            and all(cleanup[k] is True for k in ("pod_absent", "binding_absent", "policy_absent",
                                                "decision_absent", "evidence_absent")), "incomplete cleanup")


def qualify(folder: Path, row: dict) -> dict:
    """Return one index row. stdout_path is relative to folder. Pilot rows stay excluded."""
    try:
        rec, files = receipt(Path(folder).resolve(strict=True), row)
        metrics = validate(files["stdout.json"], row["concurrency"], row["attempts_per_worker"])
        require(row["attempts"] == metrics["attempts"], "wrong attempt count")
        verify(load(files["observations.json"]), row, rec, metrics)
        return dict(slot=rec["slot"], attempt=rec["attempt"], uid=rec["uid"],
                    stdout_path="stdout.json", stdout_sha256=rec["sha256"]["stdout.json"],
                    qualification="pilot" if rec["kind"] == "pilot" else "passed")
    except (OSError, KeyError, TypeError, IndexError, AttributeError) as error:
        raise ValueError(f"incomplete F4 receipt ({error})") from error
