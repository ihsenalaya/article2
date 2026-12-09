#!/usr/bin/env python3
"""Replay worker hooks and direct fixture outcomes from an archived Azure session."""
import argparse
import json
from pathlib import Path

from bootstrap_pilot import CONTROL, WORKERS
from verify_file_policy import FIXTURE, TARGET


def load(directory, name):
    return json.loads((directory / (name + ".json")).read_text())


def stdout(directory, name):
    row = load(directory, name)
    if row["exit_code"] != 0:
        raise ValueError(f"Recorded command failed: {name}")
    return row["stdout"]


def replay(path):
    raw = path / "qualification"
    status = load(path, "session")
    nodes_record = "qualification-nodes"
    if not raw.is_dir():
        raw = path / "bootstrap"
        nodes_record = "nodes"
    nodes = json.loads(stdout(raw, nodes_record))["items"]
    versions = {n["metadata"]["name"]: n["status"]["nodeInfo"]["kernelVersion"] for n in nodes}
    want_kernel = status.get("qualification_kernel", versions.get(WORKERS[0]))
    if set(versions) != {CONTROL, *WORKERS} or any(versions[w] != want_kernel for w in WORKERS):
        raise ValueError("Recorded workers differ from the selected kernel or topology")
    file_verified = status.get("file_policy_verified", False)
    report = {"formal": False, "worker_kernel": want_kernel, "control_plane_kernel": versions[CONTROL],
              "file_policy_verified": file_verified, "workers": {}}
    for index, host in enumerate(WORKERS, start=1):
        programs = json.loads(stdout(raw, f"{host}-bpf-programs"))
        links = json.loads(stdout(raw, f"{host}-bpf-links"))
        linked_ids = {row["prog_id"] for row in links if row.get("attach_type") == "lsm_mac"}
        attached = {p["name"]: p["id"] for p in programs if p.get("type") == "lsm" and p["id"] in linked_ids}
        if not {"lsm_exec", "lsm_file_open", "lsm_connect"}.issubset(attached):
            raise ValueError(f"Missing recorded RuntimeGuard hook on {host}")
        result = {"attached_programs": attached}
        if file_verified:
            test = f"file-fixture-{index}"
            pod = json.loads(stdout(raw, f"{test}-identity"))
            policy = json.loads(stdout(raw, f"{test}-policy"))
            before = json.loads(stdout(raw, f"{test}-before"))
            after = json.loads(stdout(raw, f"{test}-after"))
            observed = load(raw, f"{test}-independent-read")
            uid = pod["metadata"]["uid"]
            applied = policy["status"]
            if (pod["spec"]["nodeName"] != host or policy["spec"]["binding"]["podUID"] != uid
                    or applied["appliedNodeName"] != host or applied["evidenceMode"] != "real"
                    or applied["appliedPolicyGeneration"] != policy["metadata"]["generation"]
                    or applied["verificationStatus"] != "Verified" or not applied["appliedCgroupIDs"]):
                raise ValueError(f"Signed policy link differs for {host}")
            if (before["target"] != TARGET or after["target"] != TARGET or not before["success"]
                    or stdout(raw, f"{test}-positive-read").encode() != FIXTURE or after["success"]
                    or not after["errno_is_eperm"] or after["side_effect_observed"]
                    or observed["exit_code"] == 0 or observed["stdout"] or TARGET not in observed["stderr"]
                    or "Operation not permitted" not in observed["stderr"]):
                raise ValueError(f"Fixture observations disagree on {host}")
            result.update(pod_uid=uid, policy_generation=applied["appliedPolicyGeneration"],
                          cgroup_ids=applied["appliedCgroupIDs"], denied_errno="EPERM", independent_bytes_read=0)
        report["workers"][host] = result
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--record", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    result = replay(args.record)
    with args.out.open("x") as out:
        json.dump(result, out, indent=2)
        out.write("\n")
