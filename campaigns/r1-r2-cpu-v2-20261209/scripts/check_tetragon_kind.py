#!/usr/bin/env python3
"""Verify Tetragon NRI registration and benign process observation in kind."""
import datetime
import json
from pathlib import Path
import subprocess
import time

CONTEXT = "kind-runtimeguard-r1r2-20261209"
RELEASE = "runtimeguard-r1r2-tetragon"
NAMESPACE = "runtimeguard-validation"
STAMP = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
OUT = Path(__file__).resolve().parents[1] / "local/raw" / ("tetragon-" + STAMP)
NAME = "tetragon-smoke-" + STAMP.lower()
OUT.mkdir(parents=True)


def run(label, command, *, check=True):
    r = subprocess.run(command, capture_output=True, text=True, timeout=180)
    (OUT / (label + ".json")).write_text(json.dumps({
        "command": command, "exit_code": r.returncode,
        "stdout": r.stdout, "stderr": r.stderr,
    }, indent=2) + "\n")
    if check:
        r.check_returncode()
    return r.stdout


def k(label, *args, check=True):
    return run(label, ["kubectl", "--context", CONTEXT, *args], check=check)


def main():
    if CONTEXT.removeprefix("kind-") not in run("clusters", ["kind", "get", "clusters"]).splitlines():
        raise RuntimeError("Dedicated kind cluster unavailable")
    agents = json.loads(k("runtimeguard-agents", "-n", "runtime-guard-agent-system", "get",
                         "pods", "-l", "app=runtime-guard-agent", "-o", "json"))
    if agents["items"]:
        raise RuntimeError("RuntimeGuard must be stopped before Tetragon validation")
    run("chart", ["helm", "get", "values", RELEASE, "--kube-context", CONTEXT, "-n", "kube-system", "-o", "yaml"])
    run("chart-manifest", ["helm", "get", "manifest", RELEASE, "--kube-context", CONTEXT, "-n", "kube-system"])
    pod_list = json.loads(k("components", "-n", "kube-system", "get", "pods", "-l",
                            "app.kubernetes.io/instance=" + RELEASE, "-o", "json"))
    worker = CONTEXT.removeprefix("kind-") + "-worker"
    exporters = [p for p in pod_list["items"] if p["spec"].get("nodeName") == worker
                 and any(c["name"] == "export-stdout" for c in p["spec"]["containers"])]
    if len(exporters) != 1:
        raise RuntimeError("Expected one Tetragon exporter on the dedicated worker")
    k("create-workload", "-n", NAMESPACE, "run", NAME, "--image=busybox:1.36", "--restart=Never",
      "--overrides=" + json.dumps({"spec": {"nodeName": worker}}), "--command", "--", "/bin/sh", "-c",
      "/bin/echo runtimeguard-comparator-smoke && /bin/sleep 15")
    pod = json.loads(k("workload-identity", "-n", NAMESPACE, "get", "pod", NAME, "-o", "json"))
    uid = pod["metadata"]["uid"]
    k("workload-ready", "-n", NAMESPACE, "wait", "pod/" + NAME, "--for=condition=Ready", "--timeout=90s")
    k("workload-output", "-n", NAMESPACE, "logs", NAME)
    node_hook_log = run("nri-runtime-hook", ["docker", "exec", worker, "cat", "/opt/tetragon/tetragon-oci-hook.log"], check=False)
    hook_success = any("hook request to agent succeeded" in line and
                       (NAME in line or uid in line or uid.replace("-", "_") in line)
                       for line in node_hook_log.splitlines())
    exporter = exporters[0]["metadata"]["name"]
    matched = []
    deadline = time.monotonic() + 50
    while time.monotonic() < deadline:
        r = subprocess.run(["kubectl", "--context", CONTEXT, "-n", "kube-system", "logs", exporter,
                            "-c", "export-stdout", "--since=2m"], capture_output=True, text=True, check=True)
        for line in r.stdout.splitlines():
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            process = event.get("process_exec", {}).get("process", {})
            meta = process.get("pod", {})
            if meta.get("name") == NAME and meta.get("namespace") == NAMESPACE:
                matched.append(event)
        if matched:
            break
        time.sleep(2)
    (OUT / "workload-events.jsonl").write_text("".join(json.dumps(e) + "\n" for e in matched))
    (OUT / "status.json").write_text(json.dumps({
        "formal": False, "version": "1.8.0", "runtime_hook_joined_to_pod": hook_success,
        "pod_uid": uid, "matched_exec_events": len(matched), "worker": worker,
        "pre_effect_enforcement_tested": False,
    }, indent=2) + "\n")
    if not matched or not hook_success:
        raise RuntimeError("Missing workload process events or successful NRI hook observation")


if __name__ == "__main__":
    main()
