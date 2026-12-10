#!/usr/bin/env python3
"""Recover the stopped direct run using its recorded identities and original snapshot."""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile


def stamp():
    return datetime.now(timezone.utc).isoformat()


def put(path, obj):
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(obj, indent=2) + "\n")
    tmp.replace(path)


def load(path):
    return json.loads(path.read_text())


def required(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def get_access_tag(boot, session):
    from deallocate import EXPECTED
    public = (session.parent / "access.pub").read_text().split()
    required(len(public) >= 2 and public[0] == "ssh-ed25519" and re.fullmatch(r"[A-Za-z0-9+/=]+", public[1]),
             "Invalid session public access credential")
    tags = set()
    for vm in EXPECTED:
        command = """set -eu
test "$(id -un)" = rgpilot
test ! -L "$HOME/.ssh/authorized_keys"
awk -v key=PUB '$1=="ssh-ed25519" && $2==key && $3 ~ /^runtimeguard-direct-/ && NF==3 {print $3}' "$HOME/.ssh/authorized_keys"
""".replace("PUB", shlex.quote(public[1]))
        call = boot.ssh(vm, command, timeout=16)
        call.check_returncode()
        tag = call.stdout.decode().strip()
        required(re.fullmatch(r"runtimeguard-direct-[a-f0-9]{32}", tag), f"{vm}: campaign grant is not unique")
        check = """awk -v tag=TAG '$NF==tag{n++} END{exit(n==1?0:1)}' "$HOME/.ssh/authorized_keys" """
        boot.ssh(vm, check.replace("TAG", shlex.quote(tag)), timeout=16).check_returncode()
        tags.add(tag)
    required(len(tags) == 1, "Campaign hosts disagree on the exact SSH grant")
    return tags.pop()


def optional_object(boot, label, scope):
    text = boot.kubectl(label, f"get {scope} --ignore-not-found -o json").strip()
    return json.loads(text) if text else None


def isolate(boot, session):
    from direct_series import check_nodes
    from verify_tetragon import RUNTIMEGUARD, SELECTOR, verify_isolation
    from bootstrap_pilot import WORKERS
    source = session / "qualification/trial-02/runtimeguard"
    profile = load(source / "comparison-campaign-trust-profile.json")
    anchor = profile["name"]
    match = re.fullmatch(r"runtimeguard-pilot-signing-([0-9a-f]{8})", anchor)
    required(match is not None, "Unexpected per-arm signer identity")
    namespace = "runtimeguard-mixed-" + match[1]
    required(load(source / "mixed-role-namespace.json")["stdout"].strip() == f"namespace/{namespace} created",
             "Run namespace identity mismatch")
    fixtures = {f["name"]:f["uid"] for f in load(source / "mixed-role-workloads.json")}
    required(len(fixtures)==4 and all(re.fullmatch(r"[a-f0-9-]{36}", u) for u in fixtures.values()), "Fixture identities invalid")
    pub = profile["public_key_hex"]
    pin = f"/var/lib/runtime-guard-agent/{anchor}.pin"
    required(re.fullmatch(r"[a-f0-9]{64}", pub) and pin == profile["pin_path"], "Invalid scoped signer/pin")
    for marker in ("listener-allow-stop","listener-deny-stop","transition-watch-policy-stop","transition-watch-evidence-stop","transition-verifier-stop"):
        required(load(source/(marker+".json"))["exit_code"]==0, f"Missing original service shutdown for {marker}")
    check_nodes(boot)
    tetragon = boot.kubectl("tetragon-isolation", f"-n kube-system get pods,daemonsets,deployments -l {SELECTOR} -o json")
    required(not json.loads(tetragon)["items"], "Comparator resources unexpectedly present")
    original_pub = boot.kubectl("verify-original-anchor", "-n aiops-system get configmap attestation-scheduler-public-key -o jsonpath='{.data.publicKeyHex}'").strip()
    required(original_pub == profile["original_anchor_public_key_hex"], "Original trust anchor changed")
    for worker in WORKERS:
        pin_path = "/var/lib/runtime-guard-agent/trust-anchor.pin"
        cmd = f"if sudo -n test -f {pin_path}; then sudo -n sha256sum {pin_path}; else printf absent; fi"
        actual = boot.record(worker+"-original-pin",boot.ssh(worker,cmd,timeout=14)).strip()
        required(actual==profile["original_node_pin_checksums"][worker], f"{worker}: original pin changed")
    cm = optional_object(boot, "check-arm-configmap", f"configmap/{anchor} -n aiops-system")
    if cm:
        required(cm.get("immutable") and cm["data"].get("publicKeyHex")==pub, "Unexpected live signer")
    active = []
    for label, ns, resource in RUNTIMEGUARD:
        obj = optional_object(boot, "check-"+label, f"{resource} -n {ns}")
        if obj:
            name = "agent" if label=="agent" else "manager"
            container, = [c for c in obj["spec"]["template"]["spec"]["containers"] if c["name"]==name]
            env = {e["name"]:e.get("value") for e in container.get("env",[])}
            required(env.get("TRUST_ANCHOR_CONFIGMAP_NAME")==anchor and
                     (label!="agent" or env.get("TRUST_ANCHOR_PIN_PATH")==pin),
                     f"{label}: live workload does not belong to interrupted arm")
            active.append((label,ns,resource))
    nsobj = optional_object(boot, "check-run-namespace", f"namespace/{namespace}")
    if nsobj:
        pods = json.loads(boot.kubectl("check-fixture-identities", f"get pods -n {namespace} -o json"))["items"]
        required(all(fixtures.get(p["metadata"]["name"]) == p["metadata"]["uid"] for p in pods), "Run namespace contains different Pods")
        boot.kubectl("remove-run-namespace", f"delete namespace/{namespace} --ignore-not-found --timeout=90s", timeout=100)
    for label,ns,resource in active:
        boot.kubectl("remove-signed-"+label, f"-n {ns} delete {resource} --cascade=foreground --ignore-not-found --timeout=90s",timeout=100)
    if cm:
        boot.kubectl("remove-scoped-anchor", f"-n aiops-system delete configmap/{anchor} --ignore-not-found --timeout=30s",timeout=40)
    for worker in WORKERS:
        cmd = f'if sudo -n test -f {pin}; then test "$(sudo -n cat {pin})" = {pub} && sudo -n rm -- {pin}; fi'
        boot.record(worker+"-scoped-pin-removed",boot.ssh(worker,cmd,timeout=15))
    for label,ns,resource in RUNTIMEGUARD:
        pods=json.loads(boot.kubectl("check-final-pods-"+label,f"-n {ns} get pods -o json"))["items"]
        required(not pods and optional_object(boot,"check-final-object-"+label,f"{resource} -n {ns}") is None,
                 "RuntimeGuard controller or Pod is still present")
    verify_isolation(boot)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--session",required=True,type=Path)
    parser.add_argument("--azure-dir",required=True,type=Path)
    parser.add_argument("--phase",required=True,choices=("isolate","finalize"))
    args=parser.parse_args()
    session=args.session.resolve(strict=True)
    azure=args.azure_dir.resolve(strict=True)
    sys.path.insert(0,str(azure))
    from bootstrap_pilot import Bootstrap
    from deallocate import EXPECTED
    from pilot_session import az
    from reference_resources_session import remove_series_access, restore_snapshot
    from verify_tetragon import RUNTIMEGUARD
    root=session/"recovery"
    root.mkdir(exist_ok=True,mode=0o700)
    local=Path(tempfile.mkdtemp(prefix=args.phase+"-",dir=root))
    accessfile=root/"scoped-access.private.json"
    cfg=session/"ssh_config"
    required("StrictHostKeyChecking yes" in cfg.read_text() and (session/"known_hosts").is_file(), "Missing pinned host setup")
    boot=Bootstrap(cfg,local/"commands")
    if args.phase=="isolate":
        report={"phase":"isolate","pair":2,"tool":"runtimeguard","isolated":False,"started_utc":stamp()}
        try:
            tag=get_access_tag(boot,session)
            put(accessfile,{"tag":tag})
            report["verified_host_access"]=len(EXPECTED)
            isolate(boot,session)
            report["isolated"]=True
        except Exception as exc:
            report["error"]=str(exc)
            raise
        finally:
            report["finished_utc"]=stamp()
            put(local/"receipt.json",report)
            put(root/"isolation.json",report)
        return
    account=az("account","show","--query","{id:id,name:name,isDefault:isDefault,state:state}")
    required((account["name"],account["isDefault"],account["state"])==("FHIR",True,"Enabled"),"Expected active FHIR subscription")
    # Guard the original subscription even when switched to another FHIR alias.
    from deallocate import GROUP
    group=az("group","show","--subscription",account["id"],"--name",GROUP,"--query","{campaign:tags.campaign,location:location}")
    from deallocate import CAMPAIGN
    required(group=={"campaign":CAMPAIGN,"location":"eastus2"},"Campaign identity mismatch")
    report={"phase":"finalize","formal":True,"runtimeguard_restored":False,"temporary_access_removed":False,
            "deallocation_exit":None,"started_utc":stamp(),"errors":[]}
    try:
        try:
            restore_snapshot(boot,session/"runtimeguard-snapshot")
            for label,ns,resource in RUNTIMEGUARD:
                boot.kubectl("restored-status-"+label,f"-n {ns} rollout status {resource} --timeout=120s",timeout=135)
            report["runtimeguard_restored"]=True
        except Exception as exc:
            report["errors"].append("snapshot: "+str(exc))
        try:
            tag=get_access_tag(boot,session)
            if accessfile.exists():
                required(tag==load(accessfile)["tag"],"Scoped SSH tag changed since isolation")
            remove_series_access(account["id"],tag)
            report["temporary_access_removed"]=True
        except Exception as exc:
            report["errors"].append("access: "+str(exc))
    finally:
        dealloc=local/"deallocation.jsonl"
        report["deallocation_exit"]=subprocess.run([sys.executable,azure/"deallocate.py","--subscription",account["id"],"--out",dealloc]).returncode
        if dealloc.exists():
            if not (session/"deallocation.jsonl").exists():
                (session/"deallocation.jsonl").write_bytes(dealloc.read_bytes())
            states=[json.loads(line) for line in dealloc.read_text().splitlines()]
            confirmed={r["name"] for r in states if r["event"]=="instance_status" and r["power_states"]==["PowerState/deallocated"]}
            if confirmed != set(EXPECTED):
                report["errors"].append("missing confirmed deallocations")
        else:
            report["errors"].append("deallocation journal missing")
        report["finished_utc"]=stamp()
        put(local/"receipt.json",report)
        put(root/"finalization.json",report)
        end=dict(report)
        summary=session/"qualification/recovered-series-summary.json"
        if summary.exists():
            end["direct_series"]=load(summary)
        start=session/"qualification/direct-release.json"
        if start.exists():
            end["control_plane_boot_preserved"] = True  # driver writes the direct release only after its boot-ID equality gate.
        if not (session/"session.json").exists():
            put(session/"session.json",end)
    required(not report["errors"] and report["deallocation_exit"]==0,"Incomplete cleanup; see private finalization.json")


if __name__=="__main__":
    main()
