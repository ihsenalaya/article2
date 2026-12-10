"""Capture scoped RuntimeGuard evidence on the pilot VM at API receipt."""
from contextlib import contextmanager
import json
import re
import shlex
import time

from bootstrap_pilot import KUBECTL, PILOT
from verify_file_policy import TOOLS


def read_watch(bootstrap, remote, resource):
    filename = f"{remote}/{resource}.jsonl"
    reply = bootstrap.ssh(PILOT, f"if test -f {filename}; then cat {filename}; fi", timeout=12)
    reply.check_returncode()
    rows = [json.loads(line) for line in reply.stdout.splitlines(keepends=True) if line.endswith(b"\n")]
    return reply.stdout, rows


def wait_for_watch(bootstrap, remote, resource, predicate, timeout):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        _, rows = read_watch(bootstrap, remote, resource)
        if any(row["type"] in ("WATCH_GAP", "WATCH_ERROR", "COLLECTION_STOPPED") for row in rows):
            raise RuntimeError(f"The {resource} watch interrupted before the required observation")
        for row in rows:
            if predicate(row):
                return row
        time.sleep(2)
    raise RuntimeError(f"The required {resource} watch observation did not arrive")


@contextmanager
def collect_permission_evidence(bootstrap, namespace, name, *, duration_seconds=230, unit_prefix=None):
    """Start both read-only collectors before applying the first decision."""
    remote = bootstrap.record("transition-watch-directory", bootstrap.ssh(
        PILOT, "mktemp -d /tmp/runtimeguard-transition-proof.XXXXXXXXXX", timeout=10)).strip()
    if not re.fullmatch(r"/tmp/runtimeguard-transition-proof\.[a-zA-Z0-9]{10}", remote):
        raise RuntimeError("Unexpected pilot VM watch directory")
    agent = f"{remote}/collector"
    bootstrap.record("transition-watch-upload", bootstrap.ssh(
        PILOT, f"cat > {agent} && chmod 0755 {agent}",
        body=(TOOLS / "r1r2-collect-evidence").read_bytes(), timeout=45))
    context = shlex.quote(bootstrap.kubectl("transition-watch-context", "config current-context").strip())
    if unit_prefix is not None and not re.fullmatch(r"runtimeguard-rg-proof-[a-f0-9]{8}", unit_prefix):
        raise ValueError("Unexpected proof collector service prefix")
    launched = []
    try:
        for resource, scope in (("policy", namespace), ("evidence", "aiops-system")):
            prefix = f"{remote}/{resource}"
            collector = (
                f"{agent} --kubeconfig .kube/runtimeguard-campaign --context {context} "
                f"--resource {resource} --namespace {shlex.quote(scope)} --name {shlex.quote(name)} "
                f"--duration {duration_seconds}s --out {prefix}.jsonl"
            )
            if unit_prefix is None:
                command = f"nohup {collector} </dev/null >{prefix}.log 2>&1 & echo $! >{prefix}.pid"
            else:
                command = (f"sudo -n systemd-run --unit={unit_prefix}-{resource} --uid=rgpilot "
                           "--working-directory=/home/rgpilot --property=CPUAccounting=yes --property=MemoryAccounting=yes "
                           f"--property=StandardOutput=append:{prefix}.log --property=StandardError=inherit {collector}")
            bootstrap.record(f"transition-watch-{resource}-start", bootstrap.ssh(PILOT, command, timeout=12))
            launched.append(resource)
        for resource in launched:
            wait_for_watch(bootstrap, remote, resource, lambda row: row["type"] == "WATCH_OPEN", 18)
        yield remote
    finally:
        closed = []
        for resource in launched:
            prefix = f"{remote}/{resource}"
            if unit_prefix is None:
                stop = (f'read -r pid < {prefix}.pid; '
                        f'if grep -zFqx {agent} /proc/"$pid"/cmdline 2>/dev/null; then kill -TERM "$pid"; fi')
            else:
                stop = f"sudo -n systemctl stop {unit_prefix}-{resource}"
            bootstrap.record(f"transition-watch-{resource}-stop", bootstrap.ssh(PILOT, stop, timeout=12))
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                content, rows = read_watch(bootstrap, remote, resource)
                (bootstrap.out / f"transition-{resource}-watch.jsonl").write_bytes(content)
                if rows and rows[-1]["type"] == "COLLECTION_STOPPED":
                    closed.append(resource)
                    break
                time.sleep(1)
        if closed != launched:
            raise RuntimeError("At least one transition watch lacks its closing record")


def wait_for_signed_receipt(bootstrap, remote, namespace, name, pod, policy):
    generation = policy["metadata"]["generation"]
    policy_hash = policy["spec"]["derivation"]["policyHash"]
    applied_cgroups = {int(cgroup) for cgroup in policy["status"]["appliedCgroupIDs"]}
    pod_cgroups = set(pod["leaf_cgroups"].values())


    def matches(row):
        evidence = row.get("object") or {}
        spec, status = evidence.get("spec", {}), evidence.get("status", {})
        return (row["type"] in ("ADDED", "MODIFIED")
                and spec.get("policyRef") == {"name": name, "namespace": namespace}
                and spec.get("nodeName") == pod["worker"] and status.get("podUID") == pod["uid"]
                and int(status.get("cgroupID") or 0) in pod_cgroups & applied_cgroups
                and status.get("policyGeneration") == generation and status.get("policyHash") == policy_hash
                and status.get("evidenceMode") == "real" and status.get("signature", {}).get("payloadDigest"))

    receipt = wait_for_watch(bootstrap, remote, "evidence", matches, 55)
    return {
        "resource_version": receipt["object"]["metadata"]["resourceVersion"],
        "received_utc": receipt["received_utc"],
        "sequence": receipt["object"]["status"]["evidenceSequence"],
        "cgroup_id": int(receipt["object"]["status"]["cgroupID"]),
        "payload_digest": receipt["object"]["status"]["signature"]["payloadDigest"],
    }
