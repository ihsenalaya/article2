#!/usr/bin/env python3
"""Replay Tetragon direct fixture outcomes from an archived Azure session."""
import argparse
import json
from pathlib import Path

from bootstrap_pilot import CONTROL, WORKERS
from verify_file_policy import FIXTURE, TARGET


def replay(directory):
    status = json.loads((directory / "session.json").read_text())
    raw = directory / "qualification"

    def load(name):
        return json.loads((raw / f"{name}.json").read_text())

    nodes = json.loads(load("qualification-nodes")["stdout"])["items"]
    versions = {n["metadata"]["name"]: n["status"]["nodeInfo"]["kernelVersion"] for n in nodes}
    expected = {CONTROL: "6.8.0-1074-azure", **dict.fromkeys(WORKERS, "6.8.0-1064-azure")}
    if versions != expected or not status["control_plane_boot_preserved"]:
        raise ValueError("Archived worker or control-plane kernel evidence differs")
    for label in ("agent", "operator"):
        if json.loads(load(f"isolated-runtimeguard-{label}")["stdout"]):
            raise ValueError(f"RuntimeGuard {label} Pods still present in the comparator snapshot")
    policy = load("tetragon-file-policy")
    namespace = policy["metadata"]["namespace"]
    registration = json.loads((directory / "nri-fixture-registration.json").read_text())
    results = {}
    for index, worker in enumerate(WORKERS, start=1):
        prefix = f"comparator-file-{index}"
        pod = json.loads(load(f"{prefix}-identity")["stdout"])
        if pod["node"] != worker or pod["namespace"] != namespace:
            raise ValueError(f"Fixture identity differs on {worker}")
        hooks = [json.loads(line) for line in registration[worker]["matched_lines"]]
        if not any(h["msg"] == "hook request to agent succeeded" and h["req-podUID"] == pod["uid"]
                   and h["req-podNamespace"] == namespace and h["req-cgroups"] for h in hooks):
            raise ValueError(f"Missing NRI registration for the fixture Pod on {worker}")
        programs = json.loads(load(f"{worker}-comparator-isolation")["stdout"])
        if any(p.get("name") in {"lsm_exec", "lsm_file_open", "lsm_connect"} for p in programs):
            raise ValueError(f"Residual RuntimeGuard programs were recorded on {worker}")
        positive = load(f"{prefix}-positive-read")
        before = json.loads(load(f"{prefix}-before")["stdout"])
        if not before["success"] or positive["exit_code"] or positive["stdout"].encode() != FIXTURE:
            raise ValueError(f"Positive fixture control failed on {worker}")
        after = json.loads(load(f"{prefix}-after")["stdout"])
        independent = load(f"{prefix}-independent-read")
        if before["target"] != TARGET or after["target"] != TARGET:
            raise ValueError(f"Fixture target differs on {worker}")
        denied = (not after["success"] and after["errno_is_eperm"] and not after["side_effect_observed"]
                  and independent["exit_code"] != 0 and not independent["stdout"]
                  and TARGET in independent["stderr"] and "Operation not permitted" in independent["stderr"])
        if denied != status["tetragon_direct_file_denial"][worker]:
            raise ValueError(f"Archived direct outcome differs on {worker}")
        rows = json.loads(load(f"{prefix}-policy-after")["stdout"])["policies"]
        active = [p for p in rows if p["namespace"] == namespace and p["name"] == policy["metadata"]["name"]]
        if len(active) != 1 or active[0]["state"] != "TP_STATE_ENABLED" or active[0]["mode"] != "TP_MODE_ENFORCE":
            raise ValueError(f"Tetragon did not report the expected loaded enforcement policy on {worker}")
        count = int(active[0].get("stats", {}).get("action_counters", {}).get("override", 0))
        if denied and count < 2:
            raise ValueError(f"Tetragon did not count both denied reads on {worker}")
        results[worker] = {"pod_uid": pod["uid"], "before_bytes": len(positive["stdout"].encode()),
                           "denied_with_eperm": denied, "independent_bytes_read": len(independent["stdout"].encode()),
                           "override_count": count, "nri_registration_verified": True}
    return {"formal": False, "versions": versions, "workers": results}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--record", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    result = replay(args.record)
    with args.out.open("x") as out:
        json.dump(result, out, indent=2)
        out.write("\n")
