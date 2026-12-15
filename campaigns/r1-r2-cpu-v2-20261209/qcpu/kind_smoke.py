"""Exercise signed audit-mode observations only on the dedicated QCPU kind cluster."""
import json
import os
from pathlib import Path
import secrets
import subprocess as sp
import sys
import time

HERE = Path(__file__).resolve().parent
LAB = "rg-qcpu-1da5ef6"
CTX = "kind-" + LAB
SYS = "aiops-system"
AG = "runtime-guard-agent-system"
OP = "runtime-guard-operator-system"
IMAGES = json.loads((HERE/"images.json").read_text())


def call(*args, body=None, env=None):
    return sp.run(args, input=body, stdout=sp.PIPE, text=True, timeout=100,
                  check=True, env=env).stdout


def k(*args, body=None):
    return call("kubectl", "--context", CTX, *args, body=body)


def apply(obj):
    k("apply", "-f", "-", body=json.dumps(obj))


def setup(bins):
    nodes = json.loads(k("get", "nodes", "-ojson"))["items"]
    names = {node["metadata"]["name"] for node in nodes}
    if names != {LAB+"-control-plane", LAB+"-worker"}:
        raise RuntimeError("Unexpected cluster")
    for node in sorted(names):
        ctr = ["docker", "exec", node, "ctr", "-n", "k8s.io", "images"]
        refs = {r.split()[0]: r.split()[2] for r in call(*ctr, "ls").splitlines()[1:] if r.strip()}
        for name, image in IMAGES.items():
            if name == "busybox" and node != LAB+"-worker":
                continue
            repo, digest = image.split("@")
            tag = repo + (":qcpu-1da5ef6" if name == "busybox" else ":1da5ef6")
            if refs.get(tag) != digest:
                raise RuntimeError("Local image mismatch: "+name)
            if image not in refs:
                call(*ctr, "tag", tag, image)
    for ns in [SYS, AG]:
        apply(dict(apiVersion="v1", kind="Namespace", metadata=dict(name=ns)))
    def keys():
        return dict(x.split("=", 1) for x in call(bins/"gen-keypair").splitlines() if "=" in x)
    issuer, signer = keys(), keys()
    apply(dict(apiVersion="v1", kind="ConfigMap", metadata=dict(name="attestation-scheduler-public-key",
          namespace=SYS), data=dict(publicKeyHex=issuer["PUBLIC_KEY_HEX"])))
    # Use stdin only and never persist the private seed in the results.
    k("create", "-f", "-", body=json.dumps(dict(apiVersion="v1", kind="Secret",
      metadata=dict(name="runtime-guard-agent-signing-key", namespace=AG),
      stringData=dict(privateKeyHex=signer["PRIVATE_KEY_HEX"]))))
    k("apply", "-f", HERE.parents[2]/"deploy/kind/upstream-aiplacementdecision-crd.yaml")
    for which in ["operator", "agent"]:
        docs = json.loads((HERE.parent/"local/raw/20261209T111218Z"/(which+"-effective.json")).read_text())
        for item in docs["items"]:
            if item["kind"] not in ("Deployment", "DaemonSet"):
                continue
            container = item["spec"]["template"]["spec"]["containers"][0]
            container["image"] = IMAGES["manager" if which == "operator" else "agent"]
            container["imagePullPolicy"] = "Never"
            for var in container["env"]:
                if var["name"] == "AGENT_IMAGE_DIGEST":
                    var["value"] = IMAGES["agent"]
            if which == "agent":
                container["args"] = ["--poll-interval=1s", "--evidence-interval=3s"]
        apply(docs)
    for ns, resource in [(OP,"deployment/runtime-guard-operator-controller-manager"),(AG,"daemonset/runtime-guard-agent")]:
        k("-n", ns, "rollout", "status", resource, "--timeout=80s")
    return issuer["PRIVATE_KEY_HEX"], signer["PUBLIC_KEY_HEX"]


def trial(out, bins, private, public):
    run = "qcpu-" + secrets.token_hex(8)
    ns = "run-" + run
    out.mkdir(mode=0o700)
    apply(dict(apiVersion="v1", kind="Namespace", metadata=dict(name=ns)))
    node = LAB + "-worker"
    apply(dict(apiVersion="v1", kind="Pod", metadata=dict(name=run, namespace=ns),
          spec=dict(nodeName=node, automountServiceAccountToken=False,
                    containers=[dict(name="fixture", image=IMAGES["busybox"], imagePullPolicy="Never",
                                     command=["sleep","240"])])))
    k("-n", ns, "wait", "pod/"+run, "--for=condition=Ready", "--timeout=55s")
    uid = json.loads(k("-n",ns,"get","pod",run,"-ojson"))["metadata"]["uid"]
    (out/"public.hex").write_text(public+"\n")
    procs = []
    try:
        for resource, scope in [("policy",ns),("evidence",SYS)]:
            procs.append(sp.Popen([bins/"collect-evidence","--context",CTX,"--namespace",scope,
                                 "--resource",resource,"--duration","38s","--out",out/(resource+".jsonl")]))
        for _ in range(100):
            if all(p.exists() and p.stat().st_size for p in (out/"policy.jsonl",out/"evidence.jsonl")):
                break
            time.sleep(.1)
        else:
            raise RuntimeError("Missing initial LIST")
        procs.append(sp.Popen([sys.executable,"-B",HERE.parent/"scripts/follow_evidence.py",
                     "--policy",out/"policy.jsonl","--evidence",out/"evidence.jsonl",
                     "--verifier",bins/"verify-evidence","--public-key-file",out/"public.hex",
                     "--policy-namespace",ns,"--duration","50","--out",out/"verdicts.jsonl"]))
        d = call(bins/"mint-test-decision","--name="+run,"--namespace="+ns,"--target-name="+run,
                 "--pod-uid="+uid,"--node-identity="+node,"--exec-enforcement-mode=audit",
                 "--exec-default-action=allow","--file-default-action=allow","--network-default-action=allow",
                 env=dict(os.environ, TRUST_ANCHOR_PRIVATE_KEY_HEX=private))
        k("create", "-f", "-", body=d)
        k("-n",ns,"patch","aiplacementdecision",run,"--subresource=status","--type=merge",
          "-p",'{"status":{"decision":"allow"}}')
        k("-n",ns,"wait","runtimesecuritypolicy/"+run,"--for=condition=EnforcementReady","--timeout=28s")
        if any(p.wait(timeout=55) for p in procs):
            raise RuntimeError("Journal collection or appraisal incomplete")
    finally:
        for p in procs:
            if p.poll() is None:
                p.terminate()
            p.wait(timeout=12)
    rows = [json.loads(x) for x in (out/"verdicts.jsonl").read_text().splitlines()]
    summary = rows[-1]
    signed = [x for x in rows if x.get("status")=="appraised"]
    if not summary["complete"] or not signed or any(x["pod_uid"] != uid for x in signed):
        raise RuntimeError("Incomplete or cross-run journal")
    result = dict(name=run, namespace=ns, uid=uid, summary=summary,
                  valid_and_authorized=sum(bool(x["verdict"]["valid"] and
                      x["verdict"]["authorized_and_compliant"]) for x in signed))
    (out/"result.json").write_text(json.dumps(result, indent=2)+"\n")
    print(result, flush=True)


if __name__ == "__main__":
    root = Path(sys.argv[1]).resolve()
    out = Path(sys.argv[2]).resolve()
    out.mkdir(mode=0o700)
    issuer, signer = setup(root/"images")
    for i in [1,2]:
        trial(out/str(i),root/"images",issuer,signer)
