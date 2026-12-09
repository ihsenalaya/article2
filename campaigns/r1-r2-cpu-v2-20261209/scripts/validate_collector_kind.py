#!/usr/bin/env python3
"""Exercise the collector against actual RuntimeGuard audit evidence on dedicated Windows kind."""
import argparse
import datetime
import json
import os
from pathlib import Path
import subprocess
import time

HERE = Path(__file__).resolve().parents[1]
ROOT = HERE.parents[1]
CLUSTER = "runtimeguard-r1r2-collector"
CONTEXT = "kind-" + CLUSTER
NS = "runtimeguard-validation"


def windows(path):
    return subprocess.check_output(["wslpath", "-w", str(path.resolve())], text=True).strip()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kubeconfig", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=False)
    context = ["kubectl.exe", "--kubeconfig", windows(args.kubeconfig), "--context", CONTEXT]
    num = 0

    def execute(argv, *, body=None, env=None, keep_output=True):
        nonlocal num
        num += 1
        call = subprocess.run(argv, input=body, capture_output=True, text=True, timeout=220, env=env)
        # Commands contain no private key. The only process that emits keys
        # runs with keep_output=False, and Secret JSON goes over stdin.
        recorded = {"step": num, "command": argv, "exit_code": call.returncode}
        if keep_output:
            recorded.update(stdout=call.stdout, stderr=call.stderr)
        (args.out / f"step-{num:03d}.json").write_text(json.dumps(recorded, indent=2)+"\n")
        call.check_returncode()
        return call.stdout

    def k(*params, **kwargs):
        return execute(context + list(params), **kwargs)

    def apply(obj):
        k("apply", "-f", "-", body=json.dumps(obj))

    nodes = json.loads(k("get", "nodes", "-o", "json"))
    roles = {n["metadata"]["name"] for n in nodes["items"]}
    if roles != {CLUSTER+"-worker", CLUSTER+"-control-plane"}:
        raise RuntimeError("refusing any context other than the two dedicated kind nodes")
    execute(["kind.exe", "load", "docker-image", "runtimeguard-r1r2-operator:local", "runtimeguard-r1r2-agent:local", "--name", CLUSTER])
    for name in ("aiops-system", "runtime-guard-agent-system", NS):
        apply({"apiVersion":"v1", "kind":"Namespace", "metadata":{"name":name}})
    keygen = str(ROOT/"operator/bin/r1r2-gen-keypair")

    def keys():
        return dict(line.split("=", 1) for line in execute([keygen], keep_output=False).splitlines() if "=" in line)

    scheduler, agent = keys(), keys()
    (args.out/"agent-public-key.txt").write_text(agent["PUBLIC_KEY_HEX"]+"\n")
    apply({"apiVersion":"v1", "kind":"ConfigMap", "metadata":{"namespace":"aiops-system","name":"attestation-scheduler-public-key"},
           "data":{"publicKeyHex":scheduler["PUBLIC_KEY_HEX"]}})
    apply({"apiVersion":"v1", "kind":"Secret", "metadata":{"namespace":"runtime-guard-agent-system","name":"runtime-guard-agent-signing-key"},
           "stringData":{"privateKeyHex":agent["PRIVATE_KEY_HEX"]}})
    k("apply", "-f", windows(ROOT/"deploy/kind/upstream-aiplacementdecision-crd.yaml"))
    baseline = HERE/"local/raw/20261209T111218Z"
    for manifest in ("operator-effective.json", "agent-effective.json"):
        apply(json.loads((baseline/manifest).read_text()))
    k("-n", "runtime-guard-operator-system", "rollout", "status", "deployment/runtime-guard-operator-controller-manager", "--timeout=180s")
    k("-n", "runtime-guard-agent-system", "rollout", "status", "daemonset/runtime-guard-agent", "--timeout=180s")
    apply({"apiVersion":"v1","kind":"Pod","metadata":{"name":"collector-smoke","namespace":NS},
           "spec":{"nodeName":CLUSTER+"-worker","containers":[{"name":"workload","image":"busybox:1.36",
           "command":["sh","-c","while true; do cat /etc/hostname >/dev/null; sleep 1; done"]}]}})
    k("-n", NS, "wait", "pod/collector-smoke", "--for=condition=Ready", "--timeout=180s")
    uid = k("-n", NS, "get", "pod", "collector-smoke", "-o", "jsonpath={.metadata.uid}")
    start = datetime.datetime.now(datetime.timezone.utc).isoformat()
    streams = []
    for resource, namespace in (("evidence", "aiops-system"), ("policy", NS)):
        outfile = args.out/(resource+".jsonl")
        cmd = [str(ROOT/"operator/bin/r1r2-collect-evidence.exe"), "--kubeconfig", windows(args.kubeconfig),
               "--context", CONTEXT, "--namespace", namespace, "--resource", resource,
               "--name", "collector-smoke", "--out", windows(outfile), "--duration", "95s"]
        streams.append((subprocess.Popen(cmd, stderr=subprocess.PIPE, text=True), resource, outfile))
    try:
        until = time.monotonic()+15
        while not all(p.exists() and '"type":"WATCH_OPEN"' in p.read_text() for _, _, p in streams):
            if time.monotonic() > until:
                raise RuntimeError("watch streams failed to open")
            time.sleep(.25)
        payload = execute([str(ROOT/"operator/bin/r1r2-mint-test-decision"), "--name=collector-smoke",
            "--namespace="+NS, "--target-name=collector-smoke", "--pod-uid="+uid, "--node-identity="+CLUSTER+"-worker",
            "--exec-enforcement-mode=audit", "--exec-default-action=allow", "--file-default-action=allow", "--network-default-action=allow"],
            env=dict(os.environ, TRUST_ANCHOR_PRIVATE_KEY_HEX=scheduler["PRIVATE_KEY_HEX"]), keep_output=False)
        k("apply", "-f", "-", body=payload)
        k("-n", NS, "patch", "aiplacementdecision", "collector-smoke", "--subresource=status",
          "--type=merge", "-p", '{"status":{"decision":"allow"}}')
        for child, resource, _ in streams:
            _, stderr = child.communicate(timeout=110)
            (args.out/(resource+"-collector-status.json")).write_text(json.dumps({"started_utc":start,
                "exit_code":child.returncode,"stderr":stderr}, indent=2)+"\n")
            if child.returncode:
                raise RuntimeError(resource+" collector failed")
    finally:
        for child, _, _ in streams:
            if child.poll() is None:
                child.terminate()
                child.wait(timeout=10)
    execute(["python3", str(HERE/"scripts/appraise_evidence.py"), "--evidence", str(args.out/"evidence.jsonl"),
        "--policy", str(args.out/"policy.jsonl"), "--verifier", str(ROOT/"operator/bin/r1r2-verify-evidence"),
        "--public-key-file", str(args.out/"agent-public-key.txt"), "--out", str(args.out/"appraisal.jsonl")])
    verdicts = [json.loads(line) for line in (args.out/"appraisal.jsonl").read_text().splitlines()]
    sequences = sorted({v["evidence_sequence"] for v in verdicts if v.get("status") == "appraised"})
    if len(sequences) < 2:
        raise RuntimeError("fewer than two successive signed evidence objects were captured")
    report = {"formal":False, "validation":"RuntimeGuard audit on Windows kind", "captured_sequences":sequences,
              "appraised_observations":sum(v.get("status") == "appraised" for v in verdicts),
              "valid_appraisals":sum(v.get("verdict", {}).get("valid") is True for v in verdicts)}
    (args.out/"status.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
