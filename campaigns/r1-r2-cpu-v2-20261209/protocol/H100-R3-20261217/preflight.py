"""H100 R3. Validate a signed external preflight receipt before loading the E10 engine.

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
LAB = HERE
import h0
import model_adapter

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
    require(isinstance(rights,list) and len(rights)==len(set(rights)) and all(
        re.fullmatch(r"/dev/nvidia(?:[0-9]+|ctl|[-]uvm(?:-tools)?|-modeset|-caps/nvidia-cap[0-9]+)",p)
        for p in rights),"ambiguous NVIDIA right")
    device = spec["deviceAccess"]
    files = spec["fileAccess"]
    require(device["defaultAction"] == "deny" and not device.get("allowedDevicePaths"), "device defaults")
    paths = {p for p in files.get("allowedPathPrefixes", []) if p.startswith("/dev/nvidia")}
    require(paths == set(rights) and not paths.intersection(files.get("deniedPathPrefixes", [])),
            "NVIDIA rule mismatch")
    return generation


def probe(pair, context):
    allow, deny = pair["allow"], pair["deny"]
    require(allow["attempt"] and deny["attempt"] and allow["attempt"] != deny["attempt"], "probe identity")
    require(allow["uid"] != deny["uid"] and allow["leaf"] != deny["leaf"] and
            allow["process_start_ns"] != deny["process_start_ns"] and
            all(type(r["process_start_ns"]) is int and r["process_start_ns"]>0 for r in (allow,deny)),"new process required")
    require(isinstance(allow["visible"], list) and allow["visible"] == deny["visible"] and "/dev/nvidia0" in allow["visible"], "device visibility")
    require(set(allow["paths"]) == set(deny["paths"]) | {"/dev/nvidia0"} and
            "/dev/nvidia0" not in deny["paths"], "permission contrast")
    require(len(allow["visible"])==len(set(allow["visible"])) and set(allow["paths"])<=set(allow["visible"]),
            "device mismatch")
    for record in (allow, deny):
        generation = policy(record["policy"], context["node"], record["uid"], record["leaf"], record["paths"])
        event = record["hook"]
        require(record["boot"] == context["boot"] and record["gpu"] == context["gpu"] and
                record["image"] == context["image"] and record["trusted_derive"] is True, "cold or unrelated probe")
        require(all(type(event[k]) is int for k in ("generation","leaf","pid","tid","prior_ret")) and event["operation"]=="DEVICE_OPEN" and event["name"] == "lsm/file_open" and event["path"] == "/dev/nvidia0" and
                event["generation"] == generation and event["leaf"] == record["leaf"] and
                event["attempt"] == record["attempt"] and event["pid"] == record["pid"] and
                event["tid"] == record["tid"] and event["prior_ret"] == 0, "unattributed device open")
        require(all(type(record[k]) is int for k in ("errno","pid","tid","map_enforcement",
                "lost","deny_override","benchmark_mode")) and min(record["pid"],record["tid"]) > 0, "missing syscall data")
        require(record["lost"] == 0 and record["map_enforcement"] == 1 and
                record["deny_override"] == 0 and record["benchmark_mode"] == 0, "inactive or override")
    def control_rules(record):
        from copy import deepcopy
        spec=deepcopy(record["policy"]["spec"])
        # Pod identity and signed hashes are fresh. Compare the effective
        # operation rules, including defaults and every non-target path.
        for key in ("derivation","targetRef","decisionRef"):
            spec.pop(key,None)
        spec["binding"].pop("podUID",None)
        spec["binding"].pop("podSpecHash",None)
        paths=spec["fileAccess"]["allowedPathPrefixes"]
        if record is allow:
            require(paths.count("/dev/nvidia0")==1,"target duplication")
            paths.remove("/dev/nvidia0")
        spec["fileAccess"]["allowedPathPrefixes"]=sorted(paths)
        return canonical(spec)
    require(control_rules(allow)==control_rules(deny),"more than one rule changed")
    require(allow["opened"] is True and allow["hook"]["verdict"] == "allow" and allow["errno"] == 0 and
            allow["inference_engine"] == "vllm" and allow["inference_ok"] is True, "positive control")
    require(deny["hook"]["verdict"] == "deny" and deny["errno"] == 1 and
            deny["opened"] is False and deny["inference_ok"] is False, "no demonstrated EPERM")


HOOKS={"lsm/file_open","lsm/bprm_check_security","lsm/socket_connect"}
def strict_load(raw):
    def pairs(xs):
        require(len(xs)==len(dict(xs)),"duplicate JSON key")
        return dict(xs)
    return json.loads(raw,object_pairs_hook=pairs)

def manifest():
    return hashlib.sha256(canonical({
        n:hashlib.sha256((HERE/n).read_bytes()).hexdigest() for n in
        ("inputs.json","stack.json","tokens.json","h0.py","model_adapter.py","preflight.py")
    })).hexdigest()

def validate(receipt, public_hex, expected, now, action="E10"):
    body=receipt["body"]
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_hex)).verify(
        bytes.fromhex(receipt["signature"]),canonical(body))
    require(action in ("H0-transformers","H0-vllm","E10") and body["schema"]=="rg-h100-enforce-v3" and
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
    require(policy(body["policy"],expected["node"],expected["uid"],expected["leaf"],body["paths"])
            ==expected["generation"],"generation mismatch")
    trace=body["policy"]["spec"]["derivation"]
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
