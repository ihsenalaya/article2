#!/usr/bin/env python3
"""Check a signed direct file rule against a benign fixture on each worker."""
import json
from itertools import count
import os
from pathlib import Path
import subprocess
import time
import uuid

from bootstrap_pilot import CAMPAIGN, PILOT, WORKERS, KUBECTL

TOOLS = CAMPAIGN.parent.parent / "operator/bin"
TARGET = "/validation/pilot.txt"
FIXTURE = b"RuntimeGuard Azure policy fixture\n"


def prepare_file_policy_checks(bootstrap, signer_path, workers, evidence_mode):
    namespace = "runtimeguard-pilot-file-" + uuid.uuid4().hex[:8]
    if signer_path.stat().st_mode & 0o077:
        raise RuntimeError("Scheduler signing key is not private")
    scheduler = json.loads(signer_path.read_text())
    configured = bootstrap.kubectl("file-pilot-scheduler-trust", "-n aiops-system get configmap "
                                  "attestation-scheduler-public-key -o jsonpath='{.data.publicKeyHex}'").strip()
    if configured != scheduler["PUBLIC_KEY_HEX"]:
        raise RuntimeError("The original signer does not match the deployed trust anchor")
    bootstrap.kubectl("file-pilot-namespace", f"create namespace {namespace}")
    for index, host in enumerate(workers, start=1):
        name = f"file-fixture-{index}"
        pod = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": name, "namespace": namespace},
                         "spec": {"nodeName": host, "restartPolicy": "Never", "automountServiceAccountToken": False,
                                  "containers": [{"name": "fixture", "image": "busybox:1.36",
                                                  "command": ["sh", "-c", f"printf '%s' \"$PILOT_FIXTURE\" > {TARGET} && exec sleep 180"],
                                                  "env": [{"name": "PILOT_FIXTURE", "value": FIXTURE.decode()}],
                                                  "volumeMounts": [{"name": "fixture", "mountPath": "/validation"}]}],
                                  "volumes": [{"name": "fixture", "emptyDir": {}}]}}
        bootstrap.kubectl(f"create-{name}", "create -f -", body=json.dumps(pod).encode())
        scope = f"-n {namespace}"
        bootstrap.kubectl(f"{name}-ready", f"{scope} wait --for=condition=Ready pod/{name} --timeout=90s", timeout=100)
        data = json.loads(bootstrap.kubectl(f"{name}-identity", f"{scope} get pod {name} -o json"))
        uid = data["metadata"]["uid"]
        inside = f"{scope} exec -i {name} --"
        probe = (TOOLS / "r1r2-lsm-probe").read_bytes()
        bootstrap.kubectl(f"{name}-probe", f"{inside} sh -c 'cat > /tmp/lsm-probe && chmod 0755 /tmp/lsm-probe'", body=probe)
        direct_probe = f"{scope} exec {name} -- /tmp/lsm-probe --op=file --target={TARGET}"
        before = json.loads(bootstrap.kubectl(f"{name}-before", direct_probe))
        bytes_read = bootstrap.kubectl(f"{name}-positive-read", f"{scope} exec {name} -- cat {TARGET}")
        if not before["success"] or bytes_read.encode() != FIXTURE:
            raise RuntimeError(f"{host}: the independent fixture read control failed")
        decision = subprocess.check_output([TOOLS / "r1r2-mint-test-decision", f"--name={name}", f"--namespace={namespace}",
            f"--target-name={name}", f"--pod-uid={uid}", f"--node-identity={host}", "--exec-enforcement-mode=enforce",
            "--exec-default-action=allow", "--file-default-action=allow", f"--file-denied-paths={TARGET}",
            "--network-default-action=allow"], env=dict(os.environ, TRUST_ANCHOR_PRIVATE_KEY_HEX=scheduler["PRIVATE_KEY_HEX"]),
            timeout=10)
        bootstrap.create_signed_decision(f"{name}-signed-decision", decision)
        bootstrap.kubectl(f"{name}-approve", f"{scope} patch aiplacementdecision {name} --subresource=status "
                          "--type merge -p '{\"status\":{\"decision\":\"allow\"}}'")
        # The controller creates the policy asynchronously after approval.
        deadline = time.monotonic() + 30
        for attempt in count(1):
            if bootstrap.kubectl(f"{name}-policy-created-{attempt}", f"{scope} get runtimesecuritypolicy {name} "
                                 "--ignore-not-found -o name", timeout=12).strip():
                break
            if time.monotonic() >= deadline:
                raise RuntimeError(f"{host}: the controller did not create the policy")
            time.sleep(1)
        bootstrap.kubectl(f"{name}-policy-ready", f"{scope} wait --for=condition=EnforcementReady "
                          f"runtimesecuritypolicy/{name} --timeout=75s", timeout=85)
        policy = json.loads(bootstrap.kubectl(f"{name}-policy", f"{scope} get runtimesecuritypolicy {name} -o json"))
        applied = policy["status"]
        file_access = policy["spec"].get("fileAccess", {})
        if file_access.get("defaultAction") != "allow" or file_access.get("deniedPathPrefixes") != [TARGET]:
            raise RuntimeError(f"{host}: derived file rule differs from the signed fixture restriction")
        if (policy["spec"]["binding"]["podUID"] != uid or applied.get("evidenceMode") != evidence_mode
                or applied.get("appliedPolicyGeneration") != policy["metadata"]["generation"]
                or applied.get("appliedNodeName") != host or not applied.get("appliedCgroupIDs")
                or applied.get("verificationStatus") != "Verified" or applied.get("decision") != "active"):
            raise RuntimeError(f"{host}: signed policy lacks the current Pod and cgroup binding in {evidence_mode} mode")
        yield host, scope, name, direct_probe


def check_file_policy(bootstrap, signer_path):
    for host, scope, name, direct_probe in prepare_file_policy_checks(bootstrap, signer_path, WORKERS, "real"):
        after = json.loads(bootstrap.kubectl(f"{name}-after", direct_probe))
        cat = bootstrap.ssh(PILOT, f"{KUBECTL} {scope} exec {name} -- cat {TARGET}")
        cat_error = cat.stderr.decode(errors="replace")
        (bootstrap.out / f"{name}-independent-read.json").write_text(json.dumps({
            "exit_code": cat.returncode, "stdout": cat.stdout.decode(errors="replace"),
            "stderr": cat_error}, indent=2) + "\n")
        if (after["success"] or not after["errno_is_eperm"] or after["side_effect_observed"] or cat.returncode == 0
                or cat.stdout or TARGET not in cat_error or "Operation not permitted" not in cat_error):
            raise RuntimeError(f"{host}: expected direct denial and absence of fixture bytes were not observed")
        # Allow Kubernetes' default 30-second Pod termination grace period.
        bootstrap.kubectl(f"{name}-delete", f"{scope} delete pod {name} --wait=true --timeout=60s", timeout=70)
