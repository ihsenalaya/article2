"""D1 guest verifier for historical-format, same-boot physical device controls.

The external controller replays the native P-256 verifier over every unmodified T.
Its Ed25519 receipt commits that private chain and the two boundary readbacks.
The guest verifies the independently signed D, derives P and checks device effects.
These controls have no model inference and never authorize key release.
"""
import base64
from datetime import datetime
import hashlib
import json
import re
import struct
import zlib
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

D1_VERIFIER = "63294ae75a9f3848aa87acaed6402611711c1614f3b20b2c20f0fdc181fb4a47"
D1_MAX_CONTROL = 160*1024

def d1_need(ok, why):
    if not ok:
        raise ValueError(why)

def d1_wire(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()

def d1_sha(data):
    return hashlib.sha256(data).hexdigest()

def d1_time(ts):
    return int(datetime.fromisoformat(ts.replace("Z","+00:00")).timestamp())

def d1_open_controls(samples):
    compressed = base64.b64decode(samples,validate=True)
    stream = zlib.decompressobj()
    raw = stream.decompress(compressed,D1_MAX_CONTROL+1)
    d1_need(stream.eof and not stream.unused_data and not stream.unconsumed_tail and
            len(raw) <= D1_MAX_CONTROL, "device readback quota")
    obj = json.loads(raw)
    d1_need(d1_wire(obj)==raw and set(obj)=={"grant","withhold"}, "noncanonical device readback")
    return obj

def d1_maps(snap, cg, paths):
    def fnv(path):
        value = 14695981039346656037
        for c in path.encode():
            value = ((value^c)*1099511628211) % (2**64)
        return value
    def raw(seq):
        return bytes(int(b,0) if isinstance(b,str) else b for b in seq)
    entry = snap["config"]
    cfg = entry.get("formatted",entry)
    key, v = cfg["key"], cfg["value"]
    fields = "enforcement_mode exec_default_allow file_default_allow net_default_allow device_default_allow benchmark_mode deny_override".split()
    config = [v[k] for k in fields] if type(v) is dict else list(raw(v))[:7]
    d1_need((key if type(key) is int else int.from_bytes(raw(key),"little")) == cg and
            config == [1,0,0,0,0,0,0], "effective mode or leaf")
    seen = {}
    for entry in snap["files"]:
        row = entry.get("formatted",entry)
        k,v = row["key"], row["value"]
        leaf,h = (int(k["cgroup_id"]),int(k["path_hash"])) if type(k) is dict else struct.unpack("<QQ", raw(k))
        if leaf == cg:
            d1_need(h not in seen, "duplicate rule")
            seen[h] = v["allow"] if type(v) is dict else raw(v)[0]
    d1_need(seen == {fnv(path):1 for path in ["/dev/null"]+paths}, "effective rules")

def d1_verify_controls(samples, context, verify_dp):
    pair = d1_open_controls(samples)
    state = context["device_binding"]
    d1_need(state["reports_verifier"]==D1_VERIFIER and
            state["control_sha256"]==d1_sha(d1_wire(pair)), "altered control bundle")
    identities = []
    for arm, side in pair.items():
        grant = arm == "grant"
        pin = side["pin"]
        leaf = pin["leaf"]
        paths = ["/dev/nvidiactl"]+(["/dev/nvidia0"] if grant else [])
        o = side["observation"]
        cg,pid = leaf["Cgroup"],o["PID"]
        d1_need(o["UID"]==leaf["UID"] and o["Node"]==leaf["Node"]==context["node"] and
                o["Boot"]==context["boot"] and o["GPU"]==leaf["GPU"]==context["gpu"] and
                pin["agent"]==context["admission"]["agent"] and o["Image"]==leaf["ImageDigest"] and
                o["RuntimeClass"]=="nvidia" and o["ContainerDeviceObserved"] is True and
                o["RestartCount"]==0 and o["Phase"]=="running" and
                o["Cgroup"]==str(cg) and pid>0 and side["paths"]==paths, "control identity")
        identities.append((o["UID"],o["ContainerID"],cg))
        release = side["release"]
        body = release["body"]
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(state["release"])).verify(
            bytes.fromhex(release["signature"]), b"RuntimeGuard/H0/device/v1\0"+d1_wire(body))
        req = body["request"]
        d1_need(body["operation"]=="O_RDONLY" and body["path"]=="/dev/nvidia0" and
                body["issued"]<body["expires"]<=body["issued"]+4 and
                req["stage"]=="device-open" and req["uid"]==leaf["UID"] and req["gpu"]==o["GPU"] and
                req["observed"]==dict(pid=pid,boot=o["Boot"],leaf=cg,container_id=o["ContainerID"],
                                      process_start_ticks=o["StartTicks"]) and
                req["digest"]==d1_sha(side["snap"].encode()),"device-only admission")
        trace = verify_dp(side,pin,context["decision_key"],body["issued"])
        spec = side["policy"]["spec"]
        d1_need(spec["exec"]["allowedPaths"]==["/rg-device"] and
                spec["fileAccess"]["allowedPathPrefixes"]==["/dev/null"],"unexpected path")
        d1_maps(json.loads(side["snap"]),cg,paths)
        when,event_leaf,p,tid,mode,decision = side["event"]
        res = side["effect"]
        d1_need(side["policy"]["status"]["enforcementReadyMonotonicNs"] <= res["begin"] <= when <= res["end"]
                and event_leaf==cg and p==tid==pid and mode==1 and decision==int(not grant) and
                (res["major"],res["minor"])==(195,0) and
                ((res["fd"]>=0 and res["errno"]==0) if grant else (res["fd"]==-1 and res["errno"]==1)),
                "wrong device outcome")
        pre,post = side["reports"]
        for report in (pre,post):
            s = report["status"]
            d1_need(report["valid"] is True and report["signature_verified"] is True and
                    0<=report["age"]<=15 and s["podUID"]==leaf["UID"] and s["cgroupID"]==str(cg) and
                    s["policyGeneration"]==leaf["Generation"] and s["decisionHash"]==trace["decisionHash"] and
                    s["policyHash"]==trace["policyHash"] and s["evidenceMode"]=="real" and
                    s["agentIntegrity"]==dict(imageDigest=pin["agent"],digestVerified=True) and
                    s["authorizationState"]=="authorized" and s["trustBinding"]==side["binding"] and
                    not s.get("lossUnknown") and not s.get("eventsDroppedSinceLastEvidence") and
                    s["signature"]["algorithm"]=="ecdsa-p256-sha256","device report")
        a,b = pre["status"],post["status"]
        key = "deviceAccessAllowed" if grant else "deviceAccessDenied"
        d1_need(pre["approved"] is True and post["approved"] is grant and a["conformance"]=="conform" and
                b["conformance"]==("conform" if grant else "violation") and
                a["monitorEpoch"]==b["monitorEpoch"] and a["evidenceSequence"]<b["evidenceSequence"] and
                b["behavior"][key]==a.get("behavior",{}).get(key,0)+1 and
                d1_time(a["signature"]["issuedAt"])<=body["issued"]<=d1_time(b["signature"]["issuedAt"]),
                "missing report transition")
        d1_need(side["maps"]==state["maps"] and len(side["clean"])>=1 and
                all(set(row)==set(state["maps"]) and all(v==[] for v in row.values()) for row in side["clean"]) and
                side["reports_checked"]>=b["evidenceSequence"] and
                re.fullmatch("[0-9a-f]{64}",side["chain_sha256"]),"missing cleanup or chain")
    d1_need(all(len(set(column))==2 for column in zip(*identities)) and
            all(x[0]!=context["uid"] and x[2]!=context["leaf"] for x in identities),"reused control")
