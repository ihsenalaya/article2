"""Run once in a dedicated kind cluster with the local Python image preloaded."""
import argparse
import json
from pathlib import Path
import subprocess
import time

p = argparse.ArgumentParser(description=__doc__)
p.add_argument("--kubeconfig", required=True)
p.add_argument("--record", required=True, type=Path)
args = p.parse_args()
out = args.record
out.mkdir(exist_ok=False)
def k(*args_, body=None):
    return subprocess.check_output(["kubectl", "--kubeconfig", args.kubeconfig, *args_], input=body, text=True)
def save(name, value):
    (out / name).write_text(json.dumps(value, indent=2) + "\n")

context = k("config", "current-context").strip()
if not context.startswith("kind-rg-b1-"):
    raise ValueError("Dedicated Block 1 kind context required")
name = "block1-positive"
fixture = Path(__file__).with_name("fixture.py").read_text()
containers = [
    {"name": role, "image": "python:3.10-alpine", "imagePullPolicy": "Never",
     "command": ["python3", "-c", fixture, role],
     "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
                         "capabilities": {"drop": ["ALL"]}},
     "volumeMounts": [{"name": "signals", "mountPath": "/fixture"}]}
    for role in ("receiver", "sender")]
pod = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": name},
       "spec": {"automountServiceAccountToken": False, "restartPolicy": "Never",
                "activeDeadlineSeconds": 90, "securityContext": {"runAsUser": 65534, "runAsGroup": 65534,
                "fsGroup": 65534}, "containers": containers, "volumes": [{"name": "signals", "emptyDir": {}}]}}
save("pod-input.json", pod)
k("create", "-f", "-", body=json.dumps(pod))
deadline = time.monotonic() + 120
while True:
    state = json.loads(k("get", "pod", name, "-o", "json"))
    if state["status"]["phase"] in ("Succeeded", "Failed") or time.monotonic() > deadline:
        break
    time.sleep(1)
save("pod-result.json", state)
results = {}
for role in ("receiver", "sender"):
    log = k("logs", name, "-c", role)
    (out / (role + ".jsonl")).write_text(log)
    results[role] = [json.loads(line) for line in log.splitlines()]
cases = ["connected-udp", "udp-sendto", "ipv6-tcp"]
passed = state["status"]["phase"] == "Succeeded" and all(
    [r["case"] for r in results[role]] == cases and all(r["matched"] is True and r["role"] == role for r in results[role])
    for role in results)
save("summary.json", {"formal": False, "scope": "unrestricted Pod loopback positive controls", "context": context,
                      "pod_uid": state["metadata"]["uid"], "verified": passed, "results": results})
raise SystemExit(0 if passed else 1)
