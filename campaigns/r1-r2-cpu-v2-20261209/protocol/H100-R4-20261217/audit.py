"""Independent offline verifier for the R4 NVIDIA test profile. No key release."""
import hashlib
import json
import re
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

ROOT=Path(__file__).resolve().parent
R3=ROOT.parent/"H100-R3-20261217"
MODEL=json.loads((R3/"inputs.json").read_bytes())["model"]
IMAGE=json.loads((R3/"stack.json").read_bytes())["image"]
PROFILE="runtime-guard-policy-derivation/nvidia-v1"

def require(ok,why):
    if not ok:
        raise ValueError(why)

def load(raw):
    def unique(items):
        require(len(items)==len(dict(items)),"duplicate key")
        return dict(items)
    return json.loads(raw,object_pairs_hook=unique)

def wire(x,sort=False):
    # Go encoding/json uses HTML escaping and escapes U+2028 and U+2029.
    text=json.dumps(x,separators=(",",":"),sort_keys=sort,ensure_ascii=False,allow_nan=False)
    for c in "<>&\u2028\u2029":
        text=text.replace(c,"\\u%04x"%ord(c))
    return text.encode()

def digest(x):
    return hashlib.sha256(wire(x,True)).hexdigest()

def validate_pins(d,leaf,now):
    g=d["gpu_access_request"]
    for field in ("issued_at","expires_at","decision_version","decision_epoch"):
        require(type(d[field]) is int and 0<d[field]<2**53,"invalid integer")
    require(d["issued_at"]<=now<d["expires_at"],"stale D")
    require(d["image_digest"]==IMAGE==leaf["ImageDigest"] and
            d["model_digest"]==digest(MODEL)==leaf["ModelDigest"],"model or image mismatch")
    require(d["node_identity"]==leaf["Node"] and d["runtime_class"]==leaf["RuntimeClass"]=="nvidia" and
            d["pod_uid"]==leaf["UID"] and d["pod_spec_hash"]==leaf["PodSpecHash"] and
            d["gpu_identity"]==leaf["GPU"] and g["assignment_sha256"]==leaf["AssignmentSHA256"],"wrong assignment")
    require(all(re.fullmatch("[0-9a-f]{64}",v) for v in (leaf["AssignmentSHA256"],leaf["PodSpecHash"])),"invalid pins")
    require(type(leaf["Cgroup"]) is int and leaf["Cgroup"]>0 and
            type(leaf["Generation"]) is int and leaf["Generation"]>0,"invalid leaf")
    devices=g["allowed_device_paths"]
    require(isinstance(devices,list) and len(set(devices))==len(devices) and
            all(re.fullmatch(r"/dev/nvidia(0|ctl|-uvm|-uvm-tools|-modeset|-caps/nvidia-cap[0-9]+)",x)
                for x in devices),"device profile")
    for key in ("allowed_file_paths","denied_file_paths"):
        require(all(not x.startswith("/dev/nvidia") for x in d["file_policy_request"].get(key,[])),"mixed file rights")
    require(d["exec_policy_request"]["enforcement_mode"]=="enforce" and
            all(d[k+"_policy_request"]["default_action"]=="deny" for k in ("exec","file","network")),
            "policy defaults")

def derive(d,pins):
    def rules(family,keys):
        source=d[family+"_policy_request"]
        return {"defaultAction":source["default_action"],**{dest:source[k] for k,dest in keys if source.get(k)}}
    g=d["gpu_access_request"]
    device=dict(defaultAction="deny",vendor="nvidia",requireConfidentialGPU=True)
    if g["allowed_device_paths"]:
        device["allowedDevicePaths"]=g["allowed_device_paths"]
    return dict(placementDecisionRef=pins["decision"],targetRef=pins["target"],
        binding=dict(decisionID=d["decision_id"],decisionVersion=d["decision_version"],decisionEpoch=d["decision_epoch"],
                     decisionNonce=d["decision_nonce"],podUID=d["pod_uid"],podSpecHash=d["pod_spec_hash"],
                     imageDigest=d["image_digest"],modelDigest=d["model_digest"],nodeIdentity=d["node_identity"],
                     gpuIdentity=d["gpu_identity"],gpuAssignmentHash=g["assignment_sha256"],runtimeClass=d["runtime_class"]),
        enforcementMode=d["exec_policy_request"]["enforcement_mode"],
        exec=rules("exec",[("allowed_exec_paths","allowedPaths"),("denied_exec_paths","deniedPaths")]),
        fileAccess=rules("file",[("allowed_file_paths","allowedPathPrefixes"),("denied_file_paths","deniedPathPrefixes")]),
        networkEgress=rules("network",[("allowed_cidrs","allowedCIDRs"),("denied_cidrs","deniedCIDRs"),
                                       ("allowed_ports","allowedPorts")]),
        deviceAccess=device,agentIntegrity=dict(expectedImageDigest=pins["agent"]),bpfLock={})

def verify(token_bytes,spec,public,pins,now):
    # Consume the exact payload order emitted by gpu-decision. The signer pin
    # and the assignment record must be independently authenticated.
    tok=load(token_bytes)
    require(set(tok)=={"payload","signature"},"token shape")
    d=tok["payload"]
    Ed25519PublicKey.from_public_bytes(public).verify(bytes.fromhex(tok["signature"]),wire(d))
    validate_pins(d,pins["leaf"],now)
    expected=derive(d,pins)
    trace=dict(derivationVersion=PROFILE,decisionHash=digest(d),policyHash=digest(expected),tokenHash=digest(tok))
    if d["evidence_hash"]:trace["evidenceHash"]=d["evidence_hash"]
    if d["policy_hash"]:trace["upstreamPolicyHash"]=d["policy_hash"]
    require(wire(spec,True)==wire(dict(expected,derivation=trace),True),"D/P mismatch")
    return trace

def map_check(spec,leaf,plan):
    # Pure translation comparison. A plan is not a map readback.
    require(plan["CgroupID"]==leaf["Cgroup"] and plan["Config"]==dict(
        EnforcementMode=1,ExecDefaultAllow=False,FileDefaultAllow=False,NetDefaultAllow=False,DeviceDefaultAllow=False),
        "wrong leaf or mode")
    f=spec["fileAccess"]
    rules=[(path,True) for path in f.get("allowedPathPrefixes",[])+spec["deviceAccess"].get("allowedDevicePaths",[])]
    rules.extend((path,False) for path in f.get("deniedPathPrefixes",[]))
    require([(r["Path"],r["Allow"]) for r in plan["FileRules"]]==rules,"wrong file plan")
    for r in plan["FileRules"]:
        h=14695981039346656037
        for b in r["Path"].encode()[:255]:
            h=((h^b)*1099511628211)%(2**64)
        require(h==r["PathHash"],"wrong BPF path hash")
    return "/dev/nvidia0" in spec["deviceAccess"].get("allowedDevicePaths",[])
