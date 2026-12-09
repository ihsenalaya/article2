"""Recreate one benign fixture under the same name and record its actual bindings."""
import json
import os
import re
import subprocess
import time
import uuid

from bootstrap_pilot import KUBECTL, PILOT, WORKERS
from verify_file_policy import FIXTURE, TARGET, TOOLS

POD = "recreation-fixture"
POLICY = "recreation-read-restriction"
LABELS = {"runtimeguard-recreation": "fixture"}


def create_fixture(bootstrap, scope, namespace, worker, phase):
    mount = [{"name": "fixture", "mountPath": "/validation"}]
    pod = {"apiVersion": "v1", "kind": "Pod",
           "metadata": {"name": POD, "namespace": namespace, "labels": LABELS},
           "spec": {"nodeName": worker, "restartPolicy": "Never", "automountServiceAccountToken": False,
                    "initContainers": [{"name": "prepare-fixture", "image": "busybox:1.36",
                                        "command": ["sh", "-ec", f"printf '%s' \"$PILOT_FIXTURE\" > {TARGET}"],
                                        "env": [{"name": "PILOT_FIXTURE", "value": FIXTURE.decode()}],
                                        "volumeMounts": mount}],
                    "containers": [{"name": "fixture", "image": "busybox:1.36",
                                    "command": ["sleep", "300"], "volumeMounts": mount}],
                    "volumes": [{"name": "fixture", "emptyDir": {}}]}}
    bootstrap.kubectl(f"{phase}-create", "create -f -", body=json.dumps(pod).encode())
    bootstrap.kubectl(f"{phase}-ready", f"{scope} wait --for=condition=Ready pod/{POD} --timeout=90s", timeout=100)
    identity = json.loads(bootstrap.kubectl(f"{phase}-identity", f"{scope} get pod {POD} -o json"))
    uid = identity["metadata"]["uid"]
    container = identity["status"]["containerStatuses"][0]["containerID"].removeprefix("containerd://")
    if not re.fullmatch(r"[a-f0-9]{64}", container) or not re.fullmatch(r"[a-f0-9-]{36}", uid):
        raise RuntimeError(f"{phase}: unexpected Pod UID or container identity")
    if identity["spec"]["nodeName"] != worker:
        raise RuntimeError(f"{phase}: Pod scheduled on an unexpected node")
    script = b"""set -euo pipefail
pid=$(/usr/local/bin/ctr -n k8s.io tasks ls | awk -v id="$1" '$1 == id {print $2}')
[[ $pid =~ ^[0-9]+$ ]]
cgroup=$(sed -n 's/^0:://p' /proc/"$pid"/cgroup)
[[ $cgroup == /*"$2"* || $cgroup == /*"${2//_/-}"* ]]
printf '%s\\n' "$cgroup"
stat -c '%i' "/sys/fs/cgroup$cgroup"
"""
    args = f"{container} {uid.replace('-', '_')}"
    output = bootstrap.record(f"{phase}-host-cgroup", bootstrap.ssh(worker, f"sudo -n bash -s -- {args}",
                                                                      body=script, timeout=16))
    cgroup, inode = output.splitlines()
    bootstrap.kubectl(f"{phase}-probe", f"{scope} exec -i {POD} -- "
                      "sh -c 'cat >/tmp/lsm-probe && chmod 0755 /tmp/lsm-probe'",
                      body=(TOOLS / "r1r2-lsm-probe").read_bytes())
    return {"uid": uid, "worker": worker, "cgroup": cgroup, "cgroup_id": int(inode), "container_id": container}


def read_fixture(bootstrap, scope, label):
    probe = json.loads(bootstrap.kubectl(f"{label}-probe", f"{scope} exec {POD} -- "
                                         f"/tmp/lsm-probe --op=file --target={TARGET}", timeout=20))
    cat = bootstrap.ssh(PILOT, f"{KUBECTL} {scope} exec {POD} -- cat {TARGET}", timeout=20)
    raw = {"exit_code": cat.returncode, "stdout": cat.stdout.decode(), "stderr": cat.stderr.decode()}
    (bootstrap.out / f"{label}-independent-read.json").write_text(json.dumps(raw, indent=2) + "\n")
    if probe["target"] != TARGET:
        raise RuntimeError(f"{label}: the probe reported an unexpected target")
    if probe["success"] and cat.returncode == 0 and cat.stdout == FIXTURE:
        return "read_34_bytes"
    if (not probe["success"] and probe["errno_is_eperm"] and not probe["side_effect_observed"]
            and cat.returncode != 0 and not cat.stdout and TARGET in raw["stderr"]
            and "Operation not permitted" in raw["stderr"]):
        return "eperm_zero_bytes"
    return "inconsistent_read"


def wait_policy(bootstrap, label, query, predicate, *, delay=2):
    deadline = time.monotonic() + 55
    for attempt in range(1, 25):
        value = bootstrap.kubectl(f"{label}-{attempt:02}", query, timeout=15)
        if value.strip():
            row = predicate(value)
            if row:
                return row
        if time.monotonic() >= deadline:
            break
        time.sleep(delay)
    raise RuntimeError(f"{label}: the policy did not converge")


def signed_policy(bootstrap, scope, namespace, phase, pod, key):
    name = f"recreation-{phase}"
    uid, worker = pod["uid"], pod["worker"]
    command = [TOOLS / "r1r2-mint-test-decision", f"--name={name}", f"--namespace={namespace}",
               f"--target-name={POD}", f"--pod-uid={uid}", f"--node-identity={worker}",
               "--exec-enforcement-mode=enforce", "--exec-default-action=allow",
               "--file-default-action=allow", f"--file-denied-paths={TARGET}", "--network-default-action=allow"]
    decision = subprocess.check_output(command, env=dict(os.environ, TRUST_ANCHOR_PRIVATE_KEY_HEX=key), timeout=12)
    bootstrap.create_signed_decision(f"{phase}-signed-decision", decision)
    bootstrap.kubectl(f"{phase}-approve", f"{scope} patch aiplacementdecision {name} --subresource=status "
                      """--type merge -p '{"status":{"decision":"allow"}}'""")

    def verified(value):
        policy = json.loads(value)
        spec, status = policy["spec"], policy.get("status", {})
        if (spec.get("binding", {}).get("podUID") == uid and status.get("appliedNodeName") == worker
                and status.get("verificationStatus") == "Verified" and status.get("evidenceMode") == "real"
                and status.get("appliedPolicyGeneration") == policy["metadata"]["generation"]
                and pod["cgroup_id"] in [int(cgroup) for cgroup in status.get("appliedCgroupIDs", [])]
                and spec.get("fileAccess", {}).get("deniedPathPrefixes") == [TARGET]):
            return policy
        return None

    return wait_policy(bootstrap, f"{phase}-policy", f"{scope} get runtimesecuritypolicy {name} --ignore-not-found -o json",
                       verified)


def check_recreations(bootstrap, namespace, configure, *, comparator=False):
    scope = f"-n {namespace}"
    records = {}
    seen_uids, seen_cgroups = set(), set()
    for phase, worker in zip(("original", "same-worker", "other-worker"), (WORKERS[0], *WORKERS)):
        pod = create_fixture(bootstrap, scope, namespace, worker, phase)
        host_cgroup = (worker, pod["cgroup_id"])
        if pod["uid"] in seen_uids or host_cgroup in seen_cgroups:
            raise RuntimeError(f"{phase}: a recreated Pod reused a recorded identity")
        seen_uids.add(pod["uid"])
        seen_cgroups.add(host_cgroup)
        before = read_fixture(bootstrap, scope, f"{phase}-before")
        if phase == "original" and before != "read_34_bytes":
            raise RuntimeError("The unrestricted positive fixture read failed")
        if not comparator:
            rows = json.loads(bootstrap.kubectl(f"{phase}-prior-policies", f"{scope} get runtimesecuritypolicies -o json"))
            prior_bindings = [p.get("spec", {}).get("binding", {}).get("podUID") for p in rows["items"]]
            if set(prior_bindings) != seen_uids - {pod["uid"]}:
                raise RuntimeError(f"{phase}: existing signed policies do not match the previous Pod UIDs")
        else:
            prior_bindings = []
        policy = configure(phase, pod)
        after = read_fixture(bootstrap, scope, f"{phase}-after")
        records[phase] = {**pod, "before": before, "after": after, "policy": policy, "prior_bindings": prior_bindings}
        (bootstrap.out / "recreation-observations.json").write_text(json.dumps(records, indent=2) + "\n")
        bootstrap.kubectl(f"{phase}-delete", f"{scope} delete pod {POD} --wait=true --timeout=75s", timeout=90)
    expected_before = "eperm_zero_bytes" if comparator else "read_34_bytes"
    verified = all(r["after"] == "eperm_zero_bytes" for r in records.values()) and all(
        records[p]["before"] == expected_before for p in ("same-worker", "other-worker"))
    return {"formal": False, "verified": verified, "phases": records}


def verify_runtimeguard_recreation(bootstrap, signer_path):
    if signer_path.stat().st_mode & 0o077:
        raise RuntimeError("The original scheduler signer must be private")
    key = json.loads(signer_path.read_text())
    public = bootstrap.kubectl("recreation-trust", "-n aiops-system get configmap attestation-scheduler-public-key "
                              "-o jsonpath='{.data.publicKeyHex}'").strip()
    if public != key["PUBLIC_KEY_HEX"]:
        raise RuntimeError("The original signer differs from the scheduler trust anchor")
    namespace = "runtimeguard-recreate-" + uuid.uuid4().hex[:8]
    scope = f"-n {namespace}"
    bootstrap.kubectl("recreation-namespace", f"create namespace {namespace}")
    try:
        def configure(phase, pod):
            policy = signed_policy(bootstrap, scope, namespace, phase, pod, key["PRIVATE_KEY_HEX"])
            return {"name": policy["metadata"]["name"], "generation": policy["metadata"]["generation"],
                    "bound_pod_uid": policy["spec"]["binding"]["podUID"]}
        return check_recreations(bootstrap, namespace, configure)
    finally:
        bootstrap.kubectl("recreation-cleanup", f"delete namespace {namespace} --timeout=90s", timeout=105)


def verify_tetragon_recreation(bootstrap, namespace, agents):
    policy = {"apiVersion": "cilium.io/v1alpha1", "kind": "TracingPolicyNamespaced",
              "metadata": {"name": POLICY, "namespace": namespace},
              "spec": {"podSelector": {"matchLabels": LABELS},
                       "containerSelector": {"matchLabels": {"name": "fixture"}},
                       "lsmhooks": [{"hook": "file_open", "args": [{"index": 0, "type": "file"}],
                                     "selectors": [{"matchArgs": [{"index": 0, "operator": "Equal", "values": [TARGET]}],
                                                    "matchActions": [{"action": "Override", "argError": -1}]}]}]}}

    def configure(phase, pod):
        if phase == "original":
            payload = (json.dumps(policy, indent=2) + "\n").encode()
            (bootstrap.out / "recreation-tetragon-policy.json").write_bytes(payload)
            bootstrap.kubectl("recreation-tetragon-apply", "apply -f -", body=payload)

        def enabled(value):
            return next((row for row in json.loads(value).get("policies", [])
                         if row["name"] == POLICY and row["namespace"] == namespace
                         and row["state"] == "TP_STATE_ENABLED" and row["mode"] == "TP_MODE_ENFORCE"), None)

        agent = agents[pod["worker"]]
        command = f"-n kube-system exec {agent} -c tetragon -- tetra tracingpolicy list -o json"
        row = wait_policy(bootstrap, f"{phase}-tetragon-policy", command, enabled)
        return {"name": row["name"], "worker_policy_id": row["id"], "namespace": namespace}

    return check_recreations(bootstrap, namespace, configure, comparator=True)
