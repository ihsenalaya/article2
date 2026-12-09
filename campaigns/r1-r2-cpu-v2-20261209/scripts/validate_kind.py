#!/usr/bin/env python3
"""Short real-cluster validation only. Never run formal measurements here."""
import datetime
import hashlib
import json
import os
from pathlib import Path
import subprocess
import time
import yaml

HERE = Path(__file__).resolve().parents[1]
ROOT = HERE.parents[1]
CLUSTER = "runtimeguard-r1r2-20261209"
CONTEXT = "kind-"+CLUSTER
STAMP = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
OUT = HERE/"local/raw"/STAMP
OUT.mkdir(parents=True, exist_ok=False)
counter = 0


def run(cmd, *, data=None, env=None, secret=False, timeout=300, check=True, cwd=ROOT):
    global counter
    counter += 1
    t0 = time.monotonic_ns()
    start = datetime.datetime.now(datetime.timezone.utc).isoformat()
    r = subprocess.run(cmd, input=data, text=True, capture_output=True, timeout=timeout, env=env, cwd=cwd)
    if not secret:
        record = dict(command=cmd, start=start, elapsed_ns=time.monotonic_ns()-t0,
                      exit_code=r.returncode, stdout=r.stdout, stderr=r.stderr)
        (OUT/f"{counter:03d}.json").write_text(json.dumps(record, indent=2)+"\n")
    print(f"{counter:03d} exit={r.returncode} " + ("key generation (output withheld)" if secret else " ".join(cmd[:5])), flush=True)
    if check and r.returncode:
        raise RuntimeError(f"command failed ({r.returncode}); see record {counter:03d}")
    return r


def k(*args, **kwargs):
    return run(["kubectl", "--context", CONTEXT, *args], **kwargs)


def apply(obj):
    return k("apply", "-f", "-", data=json.dumps(obj))


def namespace(name):
    apply(dict(apiVersion="v1", kind="Namespace", metadata=dict(name=name, labels={"runtimeguard-campaign":CLUSTER})))


def keys():
    r = run([str(ROOT/"operator/bin/r1r2-gen-keypair")], secret=True)
    return dict(line.split("=", 1) for line in r.stdout.splitlines() if "=" in line)


def main():
    clusters = run(["kind", "get", "clusters"]).stdout.splitlines()
    if CLUSTER not in clusters:
        raise RuntimeError("dedicated cluster missing; refusing another context")
    nodes = json.loads(k("get", "nodes", "-o", "json").stdout)
    if any(not n["metadata"]["name"].startswith(CLUSTER+"-") for n in nodes["items"]):
        raise RuntimeError("unexpected node identity")
    run(["uname", "-a"])
    run(["go", "version"])
    run(["docker", "version", "--format", "{{json .Server.Version}}"])
    for node in nodes["items"]:
        name = node["metadata"]["name"]
        run(["docker", "exec", name, "sh", "-c",
             "mountpoint -q /sys/kernel/security || mount -t securityfs securityfs /sys/kernel/security; "
             "uname -a; cat /sys/kernel/security/lsm; stat -fc %T /sys/fs/cgroup; test -r /sys/kernel/btf/vmlinux"])
    for mod in ("operator", "ebpf-agent"):
        run(["go", "test", "-v", "./..."], cwd=ROOT/mod, timeout=600)
    for helper in ("gen-keypair", "mint-test-decision", "verify-evidence"):
        run(["go", "build", "-o", str(ROOT/"operator/bin"/("r1r2-"+helper)), "./cmd/"+helper], cwd=ROOT/"operator")
    run(["go", "test", "-c", "-o", "/tmp/runtimeguard-loader-r1r2.test", "./internal/loader"], cwd=ROOT/"ebpf-agent")
    run(["docker", "cp", "/tmp/runtimeguard-loader-r1r2.test", CLUSTER+"-worker:/opt/runtimeguard-loader-r1r2.test"])
    run(["docker", "exec", CLUSTER+"-worker", "env", "RUNTIME_GUARD_KERNEL_TESTS=1",
         "/opt/runtimeguard-loader-r1r2.test", "-test.v"])
    run(["kind", "load", "docker-image", "runtimeguard-r1r2-operator:local", "runtimeguard-r1r2-agent:local", "--name", CLUSTER], timeout=600)
    for name in ("aiops-system", "runtime-guard-agent-system", "runtimeguard-validation"):
        namespace(name)
    scheduler, agent = keys(), keys()
    # Private material travels only on stdin to kubectl, never in argv or logs.
    apply(dict(apiVersion="v1", kind="ConfigMap", metadata=dict(name="attestation-scheduler-public-key", namespace="aiops-system"),
               data=dict(publicKeyHex=scheduler["PUBLIC_KEY_HEX"])))
    apply(dict(apiVersion="v1", kind="Secret", metadata=dict(name="runtime-guard-agent-signing-key", namespace="runtime-guard-agent-system"),
               stringData=dict(privateKeyHex=agent["PRIVATE_KEY_HEX"])))
    (OUT/"agent-public-key.txt").write_text(agent["PUBLIC_KEY_HEX"]+"\n")
    k("apply", "-f", str(ROOT/"deploy/kind/upstream-aiplacementdecision-crd.yaml"))
    digest = run(["docker", "image", "inspect", "runtimeguard-r1r2-agent:local", "--format", "{{index .RepoDigests 0}}"]).stdout.strip()
    if "@sha256:" not in digest:
        raise RuntimeError("real image manifest digest missing")
    op = list(yaml.safe_load_all(run(["kubectl", "kustomize", str(ROOT/"operator/config/kind")]).stdout))
    for doc in op:
        if doc.get("kind") == "Deployment":
            manager = doc["spec"]["template"]["spec"]["containers"][0]
            manager["image"] = "runtimeguard-r1r2-operator:local"
            manager.setdefault("env", [])[:] = [e for e in manager.get("env", []) if e["name"] != "AGENT_IMAGE_DIGEST"]
            manager["env"].append(dict(name="AGENT_IMAGE_DIGEST", value=digest))
    agentdocs = list(yaml.safe_load_all((ROOT/"deploy/kind/agent-daemonset.yaml").read_text()))
    for doc in agentdocs:
        if doc.get("kind") == "ClusterRole":
            doc["rules"].extend([
                dict(apiGroups=["aiops.imperium.io"], resources=["aiplacementdecisions"], verbs=["get", "list", "watch"]),
                dict(apiGroups=[""], resources=["configmaps"], verbs=["get", "list", "watch"])])
        if doc.get("kind") == "DaemonSet":
            spec = doc["spec"]["template"]["spec"]
            c = spec["containers"][0]
            c["image"] = "runtimeguard-r1r2-agent:local"
            for e in c["env"]:
                if e["name"] == "AGENT_IMAGE_DIGEST": e["value"] = digest
            c.setdefault("volumeMounts", []).append(dict(name="agent-state", mountPath="/var/lib/runtime-guard-agent"))
            spec["volumes"].append(dict(name="agent-state", hostPath=dict(path="/var/lib/runtime-guard-agent", type="DirectoryOrCreate")))
    for name, docs in (("operator", op), ("agent", agentdocs)):
        manifest = dict(apiVersion="v1", kind="List", items=docs)
        (OUT/(name+"-effective.json")).write_text(json.dumps(manifest, indent=2)+"\n")
        apply(manifest)
    k("-n", "runtime-guard-operator-system", "rollout", "status", "deployment/runtime-guard-operator-controller-manager", "--timeout=180s")
    k("-n", "runtime-guard-agent-system", "rollout", "status", "daemonset/runtime-guard-agent", "--timeout=180s")
    pod = dict(apiVersion="v1", kind="Pod", metadata=dict(name="kind-smoke", namespace="runtimeguard-validation"),
               spec=dict(nodeName=CLUSTER+"-worker", containers=[dict(name="workload", image="busybox:1.36",
                         command=["sh", "-c", "while true; do cat /etc/hostname >/dev/null; sleep 1; done"])]))
    apply(pod)
    k("-n", "runtimeguard-validation", "wait", "pod/kind-smoke", "--for=condition=Ready", "--timeout=180s")
    live = json.loads(k("-n", "runtimeguard-validation", "get", "pod", "kind-smoke", "-o", "json").stdout)
    env = dict(os.environ, TRUST_ANCHOR_PRIVATE_KEY_HEX=scheduler["PRIVATE_KEY_HEX"])
    decision = run([str(ROOT/"operator/bin/r1r2-mint-test-decision"), "--name=kind-smoke", "--namespace=runtimeguard-validation",
                    "--target-name=kind-smoke", "--pod-uid="+live["metadata"]["uid"], "--node-identity="+CLUSTER+"-worker",
                    "--exec-enforcement-mode=audit", "--exec-default-action=allow", "--file-default-action=allow", "--network-default-action=allow"],
                   env=env, cwd=ROOT/"operator").stdout
    k("apply", "-f", "-", data=decision)
    k("-n", "runtimeguard-validation", "patch", "aiplacementdecision", "kind-smoke", "--subresource=status", "--type=merge", "-p", '{"status":{"decision":"allow"}}')
    k("-n", "runtimeguard-validation", "wait", "runtimesecuritypolicy/kind-smoke", "--for=condition=EnforcementReady", "--timeout=120s")
    deadline = time.monotonic()+70
    ev = None
    while time.monotonic() < deadline:
        r = k("-n", "aiops-system", "get", "runtimeplacementevidence", "kind-smoke", "-o", "json", check=False)
        if r.returncode == 0:
            candidate = json.loads(r.stdout)
            if candidate.get("status", {}).get("signature", {}).get("signature"):
                ev = candidate
                break
        time.sleep(2)
    if ev is None:
        raise RuntimeError("no signed evidence within local validation window")
    (OUT/"evidence.json").write_text(json.dumps(ev, indent=2)+"\n")
    policy = json.loads(k("-n", "runtimeguard-validation", "get", "runtimesecuritypolicy", "kind-smoke", "-o", "json").stdout)
    (OUT/"policy.json").write_text(json.dumps(policy, indent=2)+"\n")
    verified = run([str(ROOT/"operator/bin/r1r2-verify-evidence"), "--evidence-file="+str(OUT/"evidence.json"),
                    "--policy-file="+str(OUT/"policy.json"), "--public-key-hex="+agent["PUBLIC_KEY_HEX"]], cwd=ROOT/"operator")
    (OUT/"verification.json").write_text(verified.stdout)
    k("-n", "runtime-guard-agent-system", "logs", "-l", "app=runtime-guard-agent", "--tail=200", "--prefix=true")
    (OUT/"status.json").write_text(json.dumps(dict(status="local_audit_smoke_passed", formal=False,
        limits=["No active bpf LSM; no BPF-LSM denial tested", "Comparator and complete six-block harness validation still required"],
        agent_manifest_digest=digest), indent=2)+"\n")


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        (OUT/"failure.json").write_text(json.dumps(dict(error=str(e), formal=False), indent=2)+"\n")
        raise
