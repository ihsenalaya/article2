#!/usr/bin/env python3
"""Reconcile recreation pilot outcomes with Pod, cgroup and raw read records."""
import argparse
import json
from pathlib import Path

from bootstrap_pilot import CONTROL, WORKERS
from verify_file_policy import FIXTURE, TARGET
from verify_recreation import POD

PHASES = ("original", "same-worker", "other-worker")


def replay(directory, comparator):
    status = json.loads((directory / "session.json").read_text())
    raw = directory / "qualification"

    def load(name):
        return json.loads((raw / f"{name}.json").read_text())

    def output(name):
        row = load(name)
        if row["exit_code"] != 0:
            raise ValueError(f"{name} did not complete successfully")
        return row["stdout"]

    def observed(label):
        direct = json.loads(output(f"{label}-probe"))
        other = load(f"{label}-independent-read")
        if direct["target"] != TARGET:
            raise ValueError(f"Unexpected read target at {label}")
        if direct["success"] and other["exit_code"] == 0 and other["stdout"].encode() == FIXTURE:
            return "read_34_bytes"
        if (not direct["success"] and direct["errno_is_eperm"] and not direct["side_effect_observed"]
                and other["exit_code"] and not other["stdout"] and TARGET in other["stderr"]
                and "Operation not permitted" in other["stderr"]):
            return "eperm_zero_bytes"
        return "inconsistent_read"

    nodes = json.loads(output("qualification-nodes"))["items"]
    versions = {n["metadata"]["name"]: n["status"]["nodeInfo"]["kernelVersion"] for n in nodes}
    expected = {CONTROL: "6.8.0-1074-azure", **dict.fromkeys(WORKERS, "6.8.0-1064-azure")}
    if versions != expected or not status["control_plane_boot_preserved"] or status["deallocation_exit"] != 0:
        raise ValueError("The kernel setup or the deallocation differs")
    saved = status["recreation"]
    recorded = load("recreation-observations")
    if saved["phases"] != recorded:
        raise ValueError("The end-of-session and incremental recreation records differ")
    registrations = json.loads((directory / "nri-recreation-registration.json").read_text()) if comparator else {}
    seen_uids, seen_cgroups = set(), set()
    phases = {}
    for phase, worker in zip(PHASES, (WORKERS[0], *WORKERS)):
        identity = json.loads(output(f"{phase}-identity"))
        namespace, uid = identity["namespace"], identity["uid"]
        path, inode_text = output(f"{phase}-host-cgroup").splitlines()
        inode = int(inode_text)
        if (identity["name"] != POD or identity["node"] != worker or uid in seen_uids
                or (worker, inode) in seen_cgroups or not path.startswith("/")
                or (uid not in path and uid.replace("-", "_") not in path)):
            raise ValueError(f"{phase}: name, node, UID or worker-side cgroup identity differs")
        row = recorded[phase]
        if row["uid"] != uid or row["cgroup"] != path or row["cgroup_id"] != inode:
            raise ValueError(f"{phase}: recorded Pod and cgroup differ")
        if comparator:
            matched = registrations[phase]["registration"]
            if not any(r["req-podUID"] == uid and r["req-podNamespace"] == namespace
                       and r["req-cgroups"] == path and r["msg"] == "hook request to agent succeeded"
                       for r in matched):
                raise ValueError(f"{phase}: no Tetragon NRI registration for the actual cgroup")
        else:
            previous = json.loads(output(f"{phase}-prior-policies"))["items"]
            bindings = {p["spec"]["binding"]["podUID"] for p in previous}
            if bindings != seen_uids or bindings != set(row["prior_bindings"]):
                raise ValueError(f"{phase}: the earlier decision bindings differ")
            snapshots = sorted(raw.glob(f"{phase}-policy-[0-9][0-9].json"))
            policy = json.loads(output(snapshots[-1].stem))
            applied = policy["status"]
            if (policy["spec"]["binding"]["podUID"] != uid or applied["appliedNodeName"] != worker
                    or applied["verificationStatus"] != "Verified" or applied["evidenceMode"] != "real"
                    or inode not in [int(cgroup) for cgroup in applied["appliedCgroupIDs"]]
                    or applied["appliedPolicyGeneration"] != policy["metadata"]["generation"]):
                raise ValueError(f"{phase}: the new signed policy did not verify for this workload")
        before, after = observed(f"{phase}-before"), observed(f"{phase}-after")
        if before != row["before"] or after != row["after"]:
            raise ValueError(f"{phase}: the raw reads and saved observations differ")
        phases[phase] = {"worker": worker, "uid": uid, "cgroup_id": inode, "before": before, "after": after}
        seen_uids.add(uid)
        seen_cgroups.add((worker, inode))
    expected_before = "eperm_zero_bytes" if comparator else "read_34_bytes"
    verified = (phases["original"]["before"] == "read_34_bytes"
                and all(r["after"] == "eperm_zero_bytes" for r in phases.values())
                and all(phases[p]["before"] == expected_before for p in PHASES[1:]))
    if verified != saved["verified"]:
        raise ValueError("The replayed verdict differs from the session")
    return {"formal": False, "verified": verified, "node_kernels": versions, "phases": phases}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--record", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--tetragon", action="store_true")
    args = parser.parse_args()
    with args.out.open("x") as stream:
        json.dump(replay(args.record, args.tetragon), stream, indent=2)
        stream.write("\n")
