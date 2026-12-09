"""Verify signed file permission replacement under continuous benign reads."""
import json
import os
from pathlib import PurePosixPath
import shlex
import subprocess
import time
import uuid

from bootstrap_pilot import KUBECTL, PILOT, WORKERS
from verify_file_policy import TARGET, TOOLS
from verify_recreation import POD, create_fixture, read_fixture, wait_policy
from watch_permission_evidence import collect_permission_evidence, wait_for_signed_receipt

DECISION = "transition-permission"
STOP = "/tmp/runtimeguard-transition-stop"
LOAD = f"""set -eu
i=1
while [ "$i" -le 600 ] && [ ! -e {STOP} ]; do
    read -r begin idle < /proc/uptime
    probe=$(/tmp/lsm-probe --op=file --target={TARGET})
    read -r end idle < /proc/uptime
    printf '{{"attempt":%s,"worker_begin_uptime_s":"%s","worker_end_uptime_s":"%s","probe":%s}}\\n' \\
        "$i" "$begin" "$end" "$probe"
    i=$((i + 1))
    sleep 0.4
done
"""


def samples(path):
    with path.open() as stream:
        rows = [json.loads(line) for line in stream if line.endswith("\n")]
    for index, row in enumerate(rows, start=1):
        if row["attempt"] != index or row["probe"]["target"] != TARGET:
            raise RuntimeError("The live read journal has a gap or unexpected target")
    return rows


def wait_reads(path, process, start, *, denied=False):
    deadline = time.monotonic() + 24
    while time.monotonic() < deadline:
        current = samples(path)[start:]
        if len(current) >= 4 and all(
            row["probe"]["success"] != denied and row["probe"]["errno_is_eperm"] == denied
            and row["probe"]["side_effect_observed"] != denied for row in current[-4:]
        ):
            return [row["attempt"] for row in current[-4:]]
        if process.poll() is not None:
            raise RuntimeError("The continuous workload stopped before observation completed")
        time.sleep(0.5)
    raise RuntimeError("The continuous reads did not show the expected stable effect")


def pod_leaf_cgroups(pod, inventory):
    parent = PurePosixPath(pod["cgroup"]).parent
    if pod["uid"] not in parent.name and pod["uid"].replace("-", "_") not in parent.name:
        raise ValueError("The Pod UID is absent from the container's parent cgroup")
    tree = {}
    for line in inventory.splitlines():
        inode, name = line.split("\t", 1)
        relative = PurePosixPath(name)
        if relative.is_absolute() or ".." in relative.parts or int(inode) <= 0:
            raise ValueError("The worker reported an unexpected cgroup path or inode")
        tree[parent / relative] = int(inode)
    branches = {path.parent for path in tree if path != parent}
    leaves = {str(path): inode for path, inode in tree.items() if path not in branches}
    if leaves.get(pod["cgroup"]) != pod["cgroup_id"]:
        raise ValueError("The live workload container is absent from the worker cgroup tree")
    return leaves


def replace_decision(bootstrap, scope, namespace, version, pod, key, *, denied):
    label = f"transition-v{version}"
    args = [TOOLS / "r1r2-mint-test-decision", f"--name={DECISION}", f"--namespace={namespace}",
            f"--target-name={POD}", f"--pod-uid={pod['uid']}", f"--node-identity={pod['worker']}",
            f"--decision-version={version}", "--exec-enforcement-mode=enforce",
            "--exec-default-action=allow", "--file-default-action=allow", "--network-default-action=allow"]
    if denied:
        args.append(f"--file-denied-paths={TARGET}")
    body = subprocess.check_output(args, env=dict(os.environ, TRUST_ANCHOR_PRIVATE_KEY_HEX=key), timeout=12)
    submitted = time.monotonic_ns()
    receipt = bootstrap.ssh(PILOT, f"{KUBECTL} apply --server-side --field-manager=runtimeguard-pilot -f -",
                            body=body, timeout=18)
    bootstrap.record(f"{label}-submit", subprocess.CompletedProcess(receipt.args, receipt.returncode, b"", b""))
    if version == 1:
        bootstrap.kubectl(f"{label}-approve", f"{scope} patch aiplacementdecision {DECISION} --subresource=status "
                          """--type merge -p '{"status":{"decision":"allow"}}'""")
    acknowledged = time.monotonic_ns()

    cgroup_ids = set(pod.get("leaf_cgroups", {}).values())

    def verified(value):
        policy = json.loads(value)
        spec, status = policy["spec"], policy.get("status", {})
        binding = spec.get("binding", {})
        expected_paths = [TARGET] if denied else []
        applied_cgroups = {int(cgroup) for cgroup in status.get("appliedCgroupIDs", [])}
        if (binding.get("podUID") == pod["uid"] and binding.get("decisionVersion") == version
                and status.get("appliedNodeName") == pod["worker"] and status.get("verificationStatus") == "Verified"
                and status.get("evidenceMode") == "real"
                and status.get("appliedPolicyGeneration") == policy["metadata"]["generation"]
                and pod["cgroup_id"] in applied_cgroups and (not cgroup_ids or applied_cgroups <= cgroup_ids)
                and spec.get("fileAccess", {}).get("deniedPathPrefixes", []) == expected_paths):
            return policy
        return None

    applied = wait_policy(bootstrap, f"{label}-policy", f"{scope} get runtimesecuritypolicy {DECISION} "
                          "--ignore-not-found -o json", verified, delay=1)
    return applied, {"version": version, "generation": applied["metadata"]["generation"], "denied": denied,
            "coordinator_submitted_monotonic_ns": submitted, "coordinator_acknowledged_monotonic_ns": acknowledged,
            "coordinator_observed_generation_monotonic_ns": time.monotonic_ns()}


def run_load(bootstrap, scope, namespace, pod, key, *, watch_directory=None):
    journal = bootstrap.out / "transition-reads.jsonl"
    with journal.open("xb") as output, (bootstrap.out / "transition-load.stderr").open("xb") as errors:
        process = subprocess.Popen(
            ["ssh", "-F", str(bootstrap.config), PILOT, f"{KUBECTL} {scope} exec -i {POD} -- sh -s"],
            stdin=subprocess.PIPE, stdout=output, stderr=errors,
        )
        try:
            process.stdin.write(LOAD.encode())
            process.stdin.close()
            baseline = wait_reads(journal, process, 0)
            phases = []
            for version, denied in enumerate((False, True, False), start=1):
                start = len(samples(journal))
                policy, phase = replace_decision(bootstrap, scope, namespace, version, pod, key, denied=denied)
                phase["samples_received_before_submit"] = start
                phase["stable_samples"] = wait_reads(journal, process, start, denied=denied)
                label = f"transition-v{version}-effect"
                phase["independent_effect"] = read_fixture(bootstrap, scope, label)
                expected = "eperm_zero_bytes" if denied else "read_34_bytes"
                if phase["independent_effect"] != expected:
                    raise RuntimeError(f"{label}: independent read differs from the signed permission")
                phases.append(phase)
                if watch_directory:
                    (bootstrap.out / "transition-phases.json").write_text(json.dumps(phases, indent=2) + "\n")
                    phase["signed_receipt"] = wait_for_signed_receipt(
                        bootstrap, watch_directory, namespace, DECISION, pod, policy)
                (bootstrap.out / "transition-phases.json").write_text(json.dumps(phases, indent=2) + "\n")
            generations = [phase["generation"] for phase in phases]
            if generations != sorted(set(generations)):
                raise RuntimeError("Policy generations did not increase across signed decisions")
            return {"formal": False, "verified": True, "pod": pod, "baseline_samples": baseline, "phases": phases}
        finally:
            try:
                bootstrap.kubectl("transition-load-stop", f"{scope} exec {POD} -- touch {STOP}", timeout=15)
                process.wait(timeout=12)
            finally:
                if process.poll() is None:
                    process.terminate()
                    process.wait(timeout=8)


def verify_permission_transition(bootstrap, signer_path, *, watch_proofs=False):
    if signer_path.stat().st_mode & 0o077:
        raise RuntimeError("The original scheduler signer must be private")
    key = json.loads(signer_path.read_text())
    public = bootstrap.kubectl("transition-trust", "-n aiops-system get configmap attestation-scheduler-public-key "
                              "-o jsonpath='{.data.publicKeyHex}'").strip()
    if public != key["PUBLIC_KEY_HEX"]:
        raise RuntimeError("The original signer differs from the scheduler trust anchor")
    namespace = "runtimeguard-transition-" + uuid.uuid4().hex[:8]
    scope = f"-n {namespace}"
    bootstrap.kubectl("transition-namespace", f"create namespace {namespace}")
    try:
        pod = create_fixture(bootstrap, scope, namespace, WORKERS[0], "transition-fixture")
        if watch_proofs:
            parent = PurePosixPath(pod["cgroup"]).parent
            command = "sudo -n find " + shlex.quote(f"/sys/fs/cgroup{parent}") + r" -type d -printf '%i\t%P\n'"
            inventory = bootstrap.record("transition-fixture-cgroup-tree", bootstrap.ssh(
                pod["worker"], command, timeout=16))
            pod["leaf_cgroups"] = pod_leaf_cgroups(pod, inventory)
            with collect_permission_evidence(bootstrap, namespace, DECISION) as directory:
                return run_load(bootstrap, scope, namespace, pod, key["PRIVATE_KEY_HEX"], watch_directory=directory)
        return run_load(bootstrap, scope, namespace, pod, key["PRIVATE_KEY_HEX"])
    finally:
        bootstrap.kubectl("transition-cleanup", f"delete namespace {namespace} --timeout=90s", timeout=105)
