#!/usr/bin/env python3
"""Check signed evidence from the corrected agent image in a dedicated kind cluster."""
import argparse
import datetime
import json
import os
from pathlib import Path
import subprocess
import time

CAMPAIGN = Path(__file__).resolve().parents[1]
ROOT = CAMPAIGN.parent.parent
TOOLS = ROOT / "operator/bin"
CLUSTER = "runtimeguard-proof-recheck"
CONTEXT = f"kind-{CLUSTER}"
NAMESPACE = "runtimeguard-proof-check"
FIXTURE = "proof-fixture"
AGENT_NAMESPACE = "runtime-guard-agent-system"
OPERATOR_NAMESPACE = "runtime-guard-operator-system"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--kubeconfig", type=Path, required=True)
    parser.add_argument("--operator-image", required=True)
    parser.add_argument("--agent-bundle", type=Path, required=True)
    args = parser.parse_args()
    args.out.mkdir(mode=0o700, parents=True, exist_ok=False)
    base = ["kubectl", "--kubeconfig", str(args.kubeconfig), "--context", CONTEXT]

    def write(name, value):
        (args.out / f"{name}.json").write_text(json.dumps(value, indent=2) + "\n")

    def get(*command):
        return json.loads(subprocess.check_output([*base, *command, "-o", "json"], timeout=25))

    def apply(obj):
        completed = subprocess.run([*base, "apply", "-f", "-"], input=json.dumps(obj),
                                   text=True, capture_output=True, timeout=40)
        if completed.returncode:
            raise RuntimeError(f"Kubernetes apply failed for {obj['kind']}")

    nodes = get("get", "nodes")["items"]
    names = {node["metadata"]["name"] for node in nodes}
    if names != {f"{CLUSTER}-control-plane", f"{CLUSTER}-worker"}:
        raise RuntimeError("The explicit context does not identify the dedicated two-node cluster")
    config = json.loads((args.agent_bundle / "agent-image-input.json").read_text())
    digest = config["image"].rsplit(":", 1)[0] + "@" + config["manifest"]
    write("environment", {node["metadata"]["name"]: {
        key: node["status"]["nodeInfo"][key] for key in ("kernelVersion", "kubeletVersion", "containerRuntimeVersion")
    } for node in nodes})
    lsm = subprocess.run(["docker", "exec", f"{CLUSTER}-worker", "sh", "-c",
                          "cat /sys/kernel/security/lsm; stat -fc %T /sys/fs/cgroup"],
                         capture_output=True, text=True, timeout=15)
    write("kind-lsm", {"stdout": lsm.stdout, "stderr": lsm.stderr, "exit_code": lsm.returncode})
    for namespace in (NAMESPACE, "aiops-system", AGENT_NAMESPACE):
        apply({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": namespace}})

    def keypair():
        result = subprocess.run([TOOLS / "r1r2-gen-keypair"], capture_output=True, text=True, timeout=12, check=True)
        return dict(line.split("=", 1) for line in result.stdout.splitlines())

    scheduler, agent = keypair(), keypair()
    apply({"apiVersion": "v1", "kind": "ConfigMap",
           "metadata": {"name": "attestation-scheduler-public-key", "namespace": "aiops-system"},
           "data": {"publicKeyHex": scheduler["PUBLIC_KEY_HEX"]}})
    apply({"apiVersion": "v1", "kind": "Secret",
           "metadata": {"name": "runtime-guard-agent-signing-key", "namespace": AGENT_NAMESPACE},
           "stringData": {"privateKeyHex": agent["PRIVATE_KEY_HEX"]}})
    (args.out / "agent-public-key.hex").write_text(agent["PUBLIC_KEY_HEX"] + "\n")
    subprocess.run([*base, "apply", "-f", str(ROOT / "deploy/kind/upstream-aiplacementdecision-crd.yaml")],
                   capture_output=True, timeout=45, check=True)
    previous = CAMPAIGN / "local/raw/20261209T111218Z"
    for component, kind, image in (("operator", "Deployment", args.operator_image),
                                   ("agent", "DaemonSet", config["image"])):
        manifest = json.loads((previous / f"{component}-effective.json").read_text())
        controller = next(item for item in manifest["items"] if item["kind"] == kind)
        container, = controller["spec"]["template"]["spec"]["containers"]
        container["image"] = image
        container["imagePullPolicy"] = "Never"
        for item in container["env"]:
            if item["name"] == "AGENT_IMAGE_DIGEST":
                item["value"] = digest
        write(f"{component}-effective", manifest)
        apply(manifest)
    for namespace, workload in ((OPERATOR_NAMESPACE, "deployment/runtime-guard-operator-controller-manager"),
                                (AGENT_NAMESPACE, "daemonset/runtime-guard-agent")):
        subprocess.run([*base, "-n", namespace, "rollout", "status", workload, "--timeout=130s"],
                       timeout=140, check=True)
    pods = get("-n", AGENT_NAMESPACE, "get", "pods", "-l", "app=runtime-guard-agent")["items"]
    images = [container["imageID"] for pod in pods for container in pod["status"]["containerStatuses"]]
    if not images or any(not image.endswith((config["manifest"], config["config"])) for image in images):
        raise RuntimeError("The kind agent is not running the recorded image")
    write("agent-image-ids", images)

    apply({"apiVersion": "v1", "kind": "Pod", "metadata": {"name": FIXTURE, "namespace": NAMESPACE},
           "spec": {"nodeName": f"{CLUSTER}-worker", "automountServiceAccountToken": False,
                    "containers": [{"name": "fixture", "image": "busybox:1.36",
                                    "command": ["sh", "-ec", "while :; do cat /etc/hostname >/dev/null; sleep 1; done"]}]}})
    subprocess.run([*base, "-n", NAMESPACE, "wait", "pod/" + FIXTURE, "--for=condition=Ready", "--timeout=75s"],
                   timeout=83, check=True)
    pod = get("-n", NAMESPACE, "get", "pod", FIXTURE)
    uid = pod["metadata"]["uid"]
    body = subprocess.check_output([
        TOOLS / "r1r2-mint-test-decision", f"--name={FIXTURE}", f"--namespace={NAMESPACE}",
        f"--target-name={FIXTURE}", f"--pod-uid={uid}", f"--node-identity={CLUSTER}-worker",
        "--exec-enforcement-mode=audit", "--exec-default-action=allow",
        "--file-default-action=allow", "--network-default-action=allow",
    ], env=dict(os.environ, TRUST_ANCHOR_PRIVATE_KEY_HEX=scheduler["PRIVATE_KEY_HEX"]), timeout=15)
    created = subprocess.run([*base, "create", "-f", "-"], input=body, capture_output=True, timeout=25)
    if created.returncode:
        raise RuntimeError("The signed fixture decision could not be created")
    subprocess.run([*base, "-n", NAMESPACE, "patch", "aiplacementdecision", FIXTURE, "--subresource=status",
                    "--type=merge", "-p", '{"status":{"decision":"allow"}}'], timeout=25, check=True)
    subprocess.run([*base, "-n", NAMESPACE, "wait", f"runtimesecuritypolicy/{FIXTURE}",
                    "--for=condition=EnforcementReady", "--timeout=90s"], timeout=100, check=True)
    policy = get("-n", NAMESPACE, "get", "runtimesecuritypolicy", FIXTURE)
    write("policy", policy)

    deadline = time.monotonic() + 100
    versions = set()
    while time.monotonic() < deadline:
        observation = subprocess.run([*base, "-n", "aiops-system", "get", "runtimeplacementevidence", FIXTURE,
                                      "--ignore-not-found", "-o", "json"], capture_output=True, timeout=15, check=True)
        received = datetime.datetime.now(datetime.timezone.utc)
        if observation.stdout.strip():
            ev = json.loads(observation.stdout)
            version = ev["metadata"]["resourceVersion"]
            status = ev.get("status", {})
            if version not in versions and status.get("signature", {}).get("payloadDigest"):
                versions.add(version)
                prefix = f"receipt-{len(versions):02}"
                write(prefix, ev)
                reply = subprocess.run([
                    TOOLS / "r1r2-verify-evidence", "--evidence-file", args.out / f"{prefix}.json",
                    "--policy-file", args.out / "policy.json", "--public-key-hex", agent["PUBLIC_KEY_HEX"],
                    "--now-unix", str(int(received.timestamp())),
                ], capture_output=True, text=True, timeout=15)
                verdict = json.loads(reply.stdout)
                write(f"{prefix}-verdict", {"receipt_utc": received.isoformat(), "exit_code": reply.returncode,
                                             "verdict": verdict})
                if reply.returncode == 0 and verdict["valid"] and status["podUID"] == uid:
                    write("result", {"formal": False, "verified": True, "receipt": prefix,
                                     "mode": status["evidenceMode"], "prior_revocation_timestamp": status.get("revokedAt"),
                                     "agent_manifest_digest": digest, "pod_uid": uid})
                    return
        time.sleep(2)
    raise RuntimeError("The unchanged verifier accepted no proof within the kind validation window")


if __name__ == "__main__":
    main()
