#!/usr/bin/env python3
"""Short kind validation of paced workload accounting and a live TCP target."""
import argparse
from collections import Counter
import json
from pathlib import Path
import subprocess
import time

CLUSTER = "runtimeguard-r1r2-paced"
CONTEXT = "kind-" + CLUSTER
NAMESPACE = "runtimeguard-paced-validation"
HERE = Path(__file__).resolve().parents[1]
IMAGE = "runtimeguard-r1r2-perf:paced"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kubeconfig", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=False)
    kubeconfig = subprocess.check_output(["wslpath", "-w", str(args.kubeconfig.resolve())], text=True).strip()
    cmd = ["kubectl.exe", "--kubeconfig", kubeconfig, "--context", CONTEXT]

    def record(label, command, obj=None):
        proc = subprocess.run(command, input=json.dumps(obj) if obj else None,
                              capture_output=True, text=True, timeout=220)
        (args.out/(label+".json")).write_text(json.dumps({
            "command": command, "exit_code": proc.returncode, "stdout": proc.stdout, "stderr": proc.stderr,
        }, indent=2)+"\n")
        proc.check_returncode()
        return proc.stdout

    def k(label, *options, obj=None):
        return record(label, cmd+list(options), obj)

    def apply(label, obj):
        k(label, "apply", "-f", "-", obj=obj)

    nodes = json.loads(k("nodes", "get", "nodes", "-o", "json"))
    if {n["metadata"]["name"] for n in nodes["items"]} != {CLUSTER+"-control-plane", CLUSTER+"-worker"}:
        raise RuntimeError("unexpected context")
    record("load-image", ["kind.exe", "load", "docker-image", IMAGE, "--name", CLUSTER])
    apply("namespace", {"kind": "Namespace", "apiVersion": "v1", "metadata": {"name": NAMESPACE}})
    apply("listener-script", {"kind": "ConfigMap", "apiVersion": "v1",
        "metadata": {"name": "observer", "namespace": NAMESPACE},
        "data": {"record_tcp_effects.py": (HERE/"scripts/record_tcp_effects.py").read_text()}})
    apply("listener-pod", {"kind": "Pod", "apiVersion": "v1",
        "metadata": {"name": "observer", "namespace": NAMESPACE},
        "spec": {"nodeName": CLUSTER+"-control-plane", "restartPolicy": "Never",
          "tolerations": [{"key":"node-role.kubernetes.io/control-plane","operator":"Exists","effect":"NoSchedule"}],
          "containers": [{"name": "listener", "image": "python:3.10-alpine", "command": ["python3"],
            "args": ["/validation/record_tcp_effects.py", "--bind", "$(POD_IP)", "--port", "8080",
                     "--duration", "120", "--out", "/tmp/listener.jsonl"],
            "env": [{"name": "POD_IP", "valueFrom": {"fieldRef": {"fieldPath": "status.podIP"}}}],
            "volumeMounts": [{"name": "scripts", "mountPath": "/validation", "readOnly": True}],
            "readinessProbe": {"exec": {"command": ["test", "-s", "/tmp/listener.jsonl"]}, "periodSeconds": 1}}],
          "volumes": [{"name": "scripts", "configMap": {"name": "observer"}}]}})
    k("listener-ready", "-n", NAMESPACE, "wait", "pod/observer", "--for=condition=Ready", "--timeout=150s")
    ip = k("listener-ip", "-n", NAMESPACE, "get", "pod", "observer", "-o", "jsonpath={.status.podIP}")
    pods = []
    for role in ("role-a", "role-b"):
        pods.append({"kind": "Pod", "apiVersion": "v1", "metadata": {"name": role, "namespace": NAMESPACE},
            "spec": {"nodeName": CLUSTER+"-worker", "restartPolicy": "Never", "containers": [
                {"name": "workload", "image": IMAGE, "imagePullPolicy": "Never", "command": ["/perf-workload"],
                 "args": ["--op=mixed","--mixed-cycle=exec,file,network","--batch-repeats=1",
                          "--network-target="+ip+":8080","--run-id=local-paced-check","--role="+role,
                          "--offered-ops-per-second=12","--stabilization=2s","--duration=3s"]}]}})
    manifest = {"apiVersion": "v1", "kind": "List", "items": pods}
    (args.out/"workloads.json").write_text(json.dumps(manifest, indent=2)+"\n")
    apply("workload-pods", manifest)
    report = {"formal": False, "mode": "kind local reference condition", "roles": {}}
    expected_connections = 0
    for pod in pods:
        name = pod["metadata"]["name"]
        k(name+"-completed", "-n", NAMESPACE, "wait", "pod/"+name,
          "--for=jsonpath={.status.phase}=Succeeded", "--timeout=50s")
        pod_meta = json.loads(k(name+"-pod", "-n", NAMESPACE, "get", "pod", name, "-o", "json"))
        lines = k(name+"-logs", "-n", NAMESPACE, "logs", name).splitlines()
        data = [json.loads(row) for row in lines]
        phases = {row["phase"]: row for row in data if row["type"] == "phase"}
        if set(phases) != {"stabilization", "measurement"}:
            raise RuntimeError("missing workload phase")
        for phase, scheduled in (("stabilization", 24), ("measurement", 36)):
            row = phases[phase]
            totals = Counter()
            for cls in row["class_counts"].values():
                totals.update(cls)
            if (row["scheduled_ops"] != scheduled or totals["attempted"] + row["not_started_ops"] != scheduled
                    or totals["attempted"] != totals["succeeded"] + totals["errors"]
                    or row["succeeded_in_window"] + row["finished_after_window"] < totals["succeeded"]):
                raise RuntimeError("inconsistent paced workload counts")
            if (totals["errors"] or row["cpu_total_seconds"] is None
                    or row["succeeded_in_window"] + row["finished_after_window"] != totals["succeeded"]):
                raise RuntimeError("positive-control workload failed or CPU counter unavailable")
            expected_connections += row["class_counts"]["network"]["succeeded"]
        report["roles"][name] = {
            "pod_uid": pod_meta["metadata"]["uid"],
            "worker": pod_meta["spec"]["nodeName"],
            "image_id": pod_meta["status"]["containerStatuses"][0]["imageID"],
            "scheduled_measurement_ops": phases["measurement"]["scheduled_ops"],
            "completed_in_window": phases["measurement"]["succeeded_in_window"],
            "not_started": phases["measurement"]["not_started_ops"],
        }
    # Allow the accept loop a moment to record every completed handshake.
    time.sleep(.2)
    listener = k("listener-log", "-n", NAMESPACE, "exec", "observer", "--", "cat", "/tmp/listener.jsonl")
    accepts = sum(json.loads(line)["event"] == "accepted" for line in listener.splitlines())
    report.update(expected_successful_connects=expected_connections, independently_accepted_connects=accepts)
    (args.out/"status.json").write_text(json.dumps(report, indent=2)+"\n")
    if accepts != expected_connections or not accepts:
        raise RuntimeError("TCP listener and workload counts disagree")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
