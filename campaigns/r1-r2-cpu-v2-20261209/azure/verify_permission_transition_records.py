#!/usr/bin/env python3
"""Replay the three signed permission phases from the public pilot record."""
import argparse
from collections import Counter
from decimal import Decimal
import json
from pathlib import Path, PurePosixPath

from bootstrap_pilot import CONTROL, WORKERS
from deallocate import EXPECTED
from verify_file_policy import FIXTURE, TARGET
from verify_permission_transition import DECISION, samples
from verify_recreation import POD


def read_effect(probe):
    if probe["op"] != "file" or probe["target"] != TARGET:
        raise ValueError("Unexpected operation or fixture")
    status = (probe["success"], probe["errno_is_eperm"], probe["side_effect_observed"])
    return {(True, False, True): "allowed", (False, True, False): "eperm"}[status]


def replay(directory):
    raw = directory / "qualification"

    def record(name):
        return json.loads((raw / f"{name}.json").read_text())

    def output(name):
        row = record(name)
        if row["exit_code"] != 0:
            raise ValueError(f"{name} did not complete successfully")
        return row["stdout"]

    session = json.loads((directory / "session.json").read_text())
    saved = session["permission_transition"]
    if (session["deallocation_exit"] != 0 or not session["control_plane_boot_preserved"]
            or not session["hooks_verified"] or saved["formal"] or not saved["verified"]):
        raise ValueError("The session qualification or deallocation did not pass")
    power = json.loads((directory / "final-power-state.json").read_text())
    observed_vms = {row["name"]: (row["size"], row["power"]) for row in power}
    if len(power) != len(EXPECTED) or observed_vms != {
        name: (size, "VM deallocated") for name, size in EXPECTED.items()
    }:
        raise ValueError("The independent Azure query did not confirm the four VM deallocations")
    nodes = json.loads(output("qualification-nodes"))["items"]
    versions = {n["metadata"]["name"]: n["status"]["nodeInfo"]["kernelVersion"] for n in nodes}
    if versions != {CONTROL: "6.8.0-1074-azure", **dict.fromkeys(WORKERS, "6.8.0-1064-azure")}:
        raise ValueError("Unexpected kernel configuration")
    image = None
    if (raw / "transition-image-input.json").is_file():
        image = record("transition-image-input")
        agents = record("transition-image-running")
        if (len(agents) != len(WORKERS) or {agent["node"] for agent in agents} != set(WORKERS)
                or any(not agent["ready"] or not agent["image_id"].endswith((image["manifest"], image["config"]))
                       for agent in agents)):
            raise ValueError("The live RuntimeGuard agents do not match the recorded build")
    phases = record("transition-phases")
    if len(phases) != 3 or phases != saved["phases"]:
        raise ValueError("The incremental phases and final session do not match")

    pod = saved["pod"]
    identity = json.loads(output("transition-fixture-identity"))
    cgroup, inode = output("transition-fixture-host-cgroup").splitlines()
    if (identity["name"] != POD or identity["uid"] != pod["uid"] or pod["worker"] != WORKERS[0]
            or identity["node"] != pod["worker"] or cgroup != pod["cgroup"] or int(inode) != pod["cgroup_id"]
            or (pod["uid"] not in cgroup and pod["uid"].replace("-", "_") not in cgroup)
            or identity["containers"][0]["containerID"] != f"containerd://{pod['container_id']}"):
        raise ValueError("The live Pod identity and worker-side cgroup differ")
    journal = raw / "transition-reads.jsonl"
    if not journal.read_bytes().endswith(b"\n"):
        raise ValueError("The last read journal entry is incomplete")
    rows = samples(journal)
    effects, gaps = [], []
    previous_end = None
    for row in rows:
        begin = Decimal(row["worker_begin_uptime_s"])
        end = Decimal(row["worker_end_uptime_s"])
        if begin > end or (previous_end is not None and begin < previous_end):
            raise ValueError("Read journal uptime went backwards")
        if previous_end is not None:
            gaps.append(begin - previous_end)
        previous_end = end
        effects.append(read_effect(row["probe"]))

    def verify_window(attempts, earlier, effect):
        if (len(attempts) != 4 or attempts != list(range(attempts[0], attempts[0] + 4))
                or attempts[0] <= earlier or attempts[-1] > len(effects)
                or effects[attempts[0] - 1:attempts[-1]] != [effect] * 4):
            raise ValueError(f"Unexpected stable {effect} window at {attempts}")

    verify_window(saved["baseline_samples"], 0, "allowed")
    last_attempt = saved["baseline_samples"][-1]
    last_generation = last_timestamp = 0
    evidence = appraisals = None
    if any("signed_receipt" in phase for phase in phases):
        parent = PurePosixPath(cgroup).parent
        parent_inode = int(output("transition-fixture-parent-cgroup"))
        if (str(parent) != pod["parent_cgroup"] or parent_inode != pod["parent_cgroup_id"]
                or parent_inode == pod["cgroup_id"]):
            raise ValueError("The parent and container cgroups do not match the worker record")
        evidence = [json.loads(line) for line in (directory / "transition-evidence-watch.jsonl").read_text().splitlines()]
        appraisals = {row["resource_version"]: row for line in
                      (directory / "transition-appraisals.jsonl").read_text().splitlines()
                      if (row := json.loads(line)).get("status") == "appraised"}
    replayed = []
    for version, (phase, denied) in enumerate(zip(phases, (False, True, False)), 1):
        label = f"transition-v{version}"
        if phase["version"] != version or phase["denied"] != denied:
            raise ValueError(f"{label}: unexpected decision order")
        output(f"{label}-submit")
        snapshots = sorted(raw.glob(f"{label}-policy-[0-9][0-9].json"))
        policy = json.loads(output(snapshots[-1].stem))
        meta, spec, status = (policy[field] for field in ("metadata", "spec", "status"))
        binding = spec["binding"]
        expected_paths = [TARGET] if denied else []
        if image and spec["agentIntegrity"]["expectedImageDigest"] != (
            image["image"].rsplit(":", 1)[0] + "@" + image["manifest"]
        ):
            raise ValueError(f"{label}: the policy digest does not identify the running agent build")
        if (meta["name"] != DECISION or meta["namespace"] != identity["namespace"]
                or binding["podUID"] != pod["uid"] or binding["decisionVersion"] != version
                or spec["fileAccess"].get("deniedPathPrefixes", []) != expected_paths
                or status["appliedNodeName"] != pod["worker"]
                or pod["cgroup_id"] not in [int(cgroup_id) for cgroup_id in status["appliedCgroupIDs"]]
                or status["verificationStatus"] != "Verified" or status["evidenceMode"] != "real"
                or status["appliedPolicyGeneration"] != meta["generation"]
                or phase["generation"] != meta["generation"] or phase["generation"] <= last_generation):
            raise ValueError(f"{label}: the signed policy and applied generation differ")
        submitted = phase["coordinator_submitted_monotonic_ns"]
        acknowledged = phase["coordinator_acknowledged_monotonic_ns"]
        observed = phase["coordinator_observed_generation_monotonic_ns"]
        before = phase["samples_received_before_submit"]
        if not (last_timestamp < submitted <= acknowledged <= observed and last_attempt <= before):
            raise ValueError(f"{label}: the coordinator record went backwards")
        expected = "eperm" if denied else "allowed"
        verify_window(phase["stable_samples"], before, expected)
        probe = json.loads(output(f"{label}-effect-probe"))
        independent = record(f"{label}-effect-independent-read")
        if denied:
            valid_effect = (independent["exit_code"] != 0 and not independent["stdout"]
                            and TARGET in independent["stderr"] and "Operation not permitted" in independent["stderr"])
            expected_independent = "eperm_zero_bytes"
        else:
            valid_effect = independent["exit_code"] == 0 and independent["stdout"].encode() == FIXTURE
            expected_independent = "read_34_bytes"
        if read_effect(probe) != expected or not valid_effect or phase["independent_effect"] != expected_independent:
            raise ValueError(f"{label}: the independent read differs")
        last_generation, last_timestamp = phase["generation"], observed
        last_attempt = phase["stable_samples"][-1]
        result = {"version": version, "generation": last_generation,
                  "attempts": phase["stable_samples"], "independent_read": expected_independent}
        if evidence is not None:
            receipt = phase["signed_receipt"]
            appraisal = appraisals[receipt["resource_version"]]
            watched = evidence[appraisal["evidence_line"] - 1]
            proof = watched["object"]["status"]
            if (watched["received_utc"] != receipt["received_utc"]
                    or watched["object"]["metadata"]["resourceVersion"] != receipt["resource_version"]
                    or proof["signature"]["payloadDigest"] != receipt["payload_digest"]
                    or proof["evidenceSequence"] != receipt["sequence"] or proof["podUID"] != pod["uid"]
                    or int(proof["cgroupID"]) != receipt["cgroup_id"]
                    or receipt["cgroup_id"] not in {parent_inode, pod["cgroup_id"]}
                    or {parent_inode, pod["cgroup_id"]} - {int(cgroup) for cgroup in status["appliedCgroupIDs"]}
                    or proof["policyGeneration"] != last_generation
                    or proof["policyHash"] != spec["derivation"]["policyHash"]):
                raise ValueError(f"{label}: the signed proof does not bind to the applied policy and Pod")
            result["signed_receipt"] = receipt
            result["proof_valid_at_receipt"] = appraisal["verifier_exit"] == 0 and appraisal["verdict"]["valid"]
        replayed.append(result)

    output("transition-load-stop")
    output("transition-cleanup")
    verdict = {"formal": False, "verified": True, "worker": pod["worker"], "pod_uid": pod["uid"],
               "cgroup_id": pod["cgroup_id"], "baseline_attempts": saved["baseline_samples"],
               "total_attempts": len(effects), "read_outcomes": dict(Counter(effects)),
               "largest_worker_uptime_gap_between_attempts_s": str(max(gaps)),
               "phases": replayed}
    if image:
        verdict["agent_manifest_digest"] = image["manifest"]
    return verdict


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--record", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    verdict = replay(args.record)
    with args.out.open("x") as stream:
        json.dump(verdict, stream, indent=2)
        stream.write("\n")
