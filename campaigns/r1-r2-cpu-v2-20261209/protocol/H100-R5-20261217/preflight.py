"""H100 R5. Validate a signed external preflight receipt before loading the E10 engine.

This is a consumer of verified observations. It does not collect host evidence,
replace vendor attestation, authorize infrastructure, or release a key.
"""
import argparse
import hashlib
import importlib.metadata
import json
import os
from pathlib import Path
import re
import sqlite3
from contextlib import closing
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

HERE = Path(__file__).resolve().parent
import sys
BASE = HERE.parent/"H100-R3-20261217"
LAB = HERE/"verified-inputs" if (HERE/"verified-inputs").is_dir() else BASE
R4 = HERE.parent/"H100-R4-20261217"
sys.path[:0] = [str(R4),str(LAB)]
import audit
from device_controls import pair as device_pair
import h0
import model_adapter
if Path(h0.__file__).resolve().parent!=LAB.resolve() or Path(model_adapter.__file__).resolve().parent!=LAB.resolve():
    raise ImportError("workload module path drift")

MODEL = json.loads((LAB / "inputs.json").read_bytes())["model"]["revision"]


def require(value, reason):
    if not value:
        raise ValueError(reason)


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def policy(raw, host, uid, leaf, rights):
    """Check native CR fields independently of the signed verdict summary."""
    spec, state = raw["spec"], raw["status"]
    generation = raw["metadata"]["generation"]
    require(type(generation) is int and generation > 0, "generation")
    require(spec["enforcementMode"] == "enforce", "audit or unspecified mode")
    require(spec["binding"]["podUID"] == uid and
            spec["binding"]["nodeIdentity"] == host == state["appliedNodeName"], "binding")
    require(type(state["appliedPolicyGeneration"]) is int and state["appliedPolicyGeneration"] == generation and
            state["evidenceMode"] == "real" and state["decision"] == "active" and
            state["verificationStatus"] == "Verified", "inactive or simulated policy")
    ready = [c for c in state["conditions"] if c["type"] == "EnforcementReady"]
    require(len(ready) == 1 and ready[0]["status"] == "True" and
            type(ready[0]["observedGeneration"]) is int and ready[0]["observedGeneration"] == generation, "EnforcementReady")
    require(type(leaf) is int and leaf > 0 and str(leaf) in state["appliedCgroupIDs"], "wrong leaf")
    require(spec["binding"]["imageDigest"] == h0.IMAGE and spec["binding"]["runtimeClass"] == "nvidia", "image/runtime class")
    require(state["appliedCgroupIDs"]==[str(leaf)],"GPU must be applied on one leaf")
    binding=spec["binding"]
    require(type(rights) is list and len(set(rights))==len(rights) and all(
        type(x) is str and re.fullmatch(r"/dev/nvidia(0|ctl|-uvm|-uvm-tools|-modeset|-caps/nvidia-cap[0-9]+)",x)
        for x in rights),"invalid devices")
    require(re.fullmatch(r"GPU-[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}",binding["gpuIdentity"]) and
            re.fullmatch("[0-9a-f]{64}",binding["gpuAssignmentHash"]),"unsigned identity")
    require(spec["derivation"]["derivationVersion"]==audit.PROFILE,"legacy policy")
    device=spec["deviceAccess"]
    require(device["defaultAction"]=="deny" and device["requireConfidentialGPU"] is True and
            device["vendor"]=="nvidia" and device.get("allowedDevicePaths",[])==rights,"device rights")
    for group in ("fileAccess","exec","networkEgress"):
        require(spec[group]["defaultAction"]=="deny","ambiguous defaults")
    for group,keys in (("fileAccess",("allowedPathPrefixes","deniedPathPrefixes")),("exec",("allowedPaths","deniedPaths"))):
        for k in keys:
            require(all(not x.startswith("/dev/nvidia") for x in spec[group].get(k,[])),"mixed device rights")
    return generation


def verified_policy(data,pin,decision_key,now):
    leaf=pin["leaf"]
    raw=data["policy"]
    require(policy(raw,leaf["Node"],leaf["UID"],leaf["Cgroup"],data["paths"])==leaf["Generation"],"generation")
    # Keep the byte order of the Go token in a string, independent of receipt serialization.
    return audit.verify(data["token"].encode(),raw["spec"],bytes.fromhex(decision_key),pin,now)


def probe(samples,context):
    pins=context["control_pins"]
    specs={}
    records={}
    for k in ("grant","withhold"):
        data=samples[k]
        pin=pins[k]
        leaf=pin["leaf"]
        require(leaf["Node"]==context["node"] and leaf["GPU"]==context["gpu"] and
                pin["boot"]==context["boot"] and pin["agent"]==context["admission"]["agent"],"foreign controls")
        # Previous H0 controls are pinned by the verifier at their observation time.
        require(audit.digest(data)==context["control_hashes"][k],"changed observation")
        verified_policy(data,pin,context["decision_key"],context["observed_at"][k])
        records[k]=data["observation"]
        specs[k]=data["policy"]["spec"]
    require(pins["grant"]["leaf"]["Cgroup"]!=pins["withhold"]["leaf"]["Cgroup"],"reused leaf")
    require(device_pair(records,pins,specs)["control_pass"],"ineffective device control")


HOOKS={"lsm/file_open","lsm/bprm_check_security","lsm/socket_connect"}
def strict_load(raw):
    def pairs(xs):
        require(len(xs)==len(dict(xs)),"duplicate JSON key")
        return dict(xs)
    return json.loads(raw,object_pairs_hook=pairs)

def manifest():
    return hashlib.sha256(canonical({
        n:hashlib.sha256(p.read_bytes()).hexdigest() for n,p in
        [(n,LAB/n) for n in ("inputs.json","stack.json","tokens.json","h0.py","model_adapter.py")]
        +[(n,R4/n) for n in ("audit.py","device_controls.py")]+[("preflight.py",HERE/"preflight.py")]
    })).hexdigest()

def validate(receipt, public_hex, expected, now, action="E10"):
    body=receipt["body"]
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_hex)).verify(
        bytes.fromhex(receipt["signature"]),canonical(body))
    require(public_hex!=expected["decision_key"],"independent verifier pin required")
    require(action in ("H0-transformers","H0-vllm","E10") and body["schema"]=="rg-h100-enforce-v5" and
            body["action"]==action and canonical(body["context"])==canonical(expected),"wrong session")
    require(all(isinstance(expected[k],str) and expected[k] for k in
                ("session","node","boot","gpu","uid","container_id","agent_id")),"missing pins")
    for k in ("nonce","decision_hash","policy_hash","binding_hash","assignment_hash","attestation_hash"):
        require(re.fullmatch("[0-9a-f]{64}",expected[k]) is not None,"digest pin")
    require(expected["image"]==h0.IMAGE and expected["vllm"]=="0.34.0" and
            expected["runtime_class"]=="nvidia","stack pin")
    require(all(type(expected[k]) is int and expected[k]>0 for k in
                ("leaf","generation","deadline","pid","process_start_ns")),"identity or deadline")
    require(type(body["issued"]) is int and type(body["deadline"]) is int and
            0<=now-body["issued"]<=15 and now<body["deadline"]==expected["deadline"],"stale or closed session")
    require(body["engine"]==("transformers" if action=="H0-transformers" else "vllm") and
            body["revision"]==MODEL and body["manifest_sha256"]==manifest(),"wrong inference stack")
    require(isinstance(body["active_lsms"],list) and "bpf" in body["active_lsms"] and
            isinstance(body["attached"],list) and HOOKS<=set(body["attached"]),"inactive BPF-LSM")
    require(all(body[k] is True for k in ("valid","authorized_and_compliant","hardware_binding",
           "cc_on","trusted_derive","shutdown_protection","no_trace_loss","hook_mandatory","agent_live",
           "provisional_deny","independent_assignment","secure_boot","fresh_attestation","key_certified",
           "private_network","cgroup_v2","btf","map_readback")),"missing mandatory evidence")
    require(all(type(body[k]) is int for k in ("map_enforcement","deny_override","benchmark_mode")) and
            body["map_enforcement"]==1 and body["deny_override"]==body["benchmark_mode"]==0,"wrong effective mode")
    require("/dev/nvidia0" in body["paths"],"missing target")
    pin=expected["admission"]
    leaf=pin["leaf"]
    require(all(leaf[k]==expected[n] for k,n in [
        ("Node","node"),("UID","uid"),("Cgroup","leaf"),("Generation","generation"),
        ("GPU","gpu"),("AssignmentSHA256","assignment_hash"),("ImageDigest","image")]),"independent leaf mismatch")
    trace=verified_policy(body,pin,expected["decision_key"],now)
    require(trace["decisionHash"]==expected["decision_hash"] and trace["policyHash"]==expected["policy_hash"],
            "unrelated D or P")
    if action=="E10":
        h0.compare(body["h0_reference"],body["h0_vllm"])
        probe(body["device_test"],expected)
    h0.resolved_stack()
    return {"preflight_consistent":True,"engine":body["engine"],"mode":"enforce",
            "allocation_authorized":False,"key_release":False}

def consume(ledger, expected):
    # External single-host lab coordinator. The DB directory must be protected
    # and shared by every invocation. A lost database invalidates the session.
    require(isinstance(ledger,Path) and ledger.is_absolute() and ledger.is_file() and not ledger.is_symlink(),"ledger unavailable")
    with closing(sqlite3.connect(ledger.as_uri()+"?mode=rw",timeout=5,uri=True)) as conn, conn:
        conn.execute("PRAGMA synchronous=FULL")
        conn.execute("CREATE TABLE IF NOT EXISTS consumed(nonce TEXT PRIMARY KEY, session TEXT NOT NULL)")
        conn.execute("INSERT INTO consumed(nonce,session) VALUES(?,?)",(expected["nonce"],expected["session"]))

def dispatch(action,path,receipt,public_hex,expected,ledger,inspect_current):
    """External coordinator contract. No production collector or authority is bundled."""
    require(os.environ.get("RG_AUTHORIZED_PHASE")==action.split("-")[0],"phase closed")
    validate(receipt,public_hex,expected,time.time(),action)
    require(importlib.metadata.version("vllm")==expected["vllm"],"vLLM package drift")
    h0.setup_environment()
    h0.installed()
    # Full shard hashing belongs in staging, before the 15 s startup receipt.
    # Require fresh independent evidence that this same verified immutable mount
    # is still attached to this exact process, with current policy and agent.
    def current():
        require(callable(inspect_current),"live verifier unavailable")
        facts=inspect_current()
        require(facts["read_only_model_verified"] is True and facts["agent_live"] is True and
                facts["policy_effective"] is True and facts["shutdown_protected"] is True and
                facts["hardware_verified"] is True and canonical(facts["context"])==canonical(expected),
                "live evidence changed")
        validate(receipt,public_hex,expected,time.time(),action)
    current()
    consume(ledger,expected)
    current()
    if action=="E10":
        return model_adapter.Engine(path)
    return h0._sentinel(action.split("-")[1],path)

def load_engine(path,receipt,public_hex,expected,ledger=None,inspect_current=None):
    return dispatch("E10",path,receipt,public_hex,expected,ledger,inspect_current)

if __name__=="__main__":
    cli=argparse.ArgumentParser(description="Offline verification only")
    cli.add_argument("receipt",type=Path)
    cli.add_argument("pinned_public_hex",type=Path)
    cli.add_argument("expected_context",type=Path)
    cli.add_argument("--action",choices=("H0-transformers","H0-vllm","E10"),default="E10")
    args=cli.parse_args()
    print(json.dumps(validate(strict_load(args.receipt.read_bytes()),args.pinned_public_hex.read_text().strip(),
                              strict_load(args.expected_context.read_bytes()),time.time(),args.action)))
