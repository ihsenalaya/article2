"""Independent, read-only verifier for an already closed, detached D1 Pod.

No enrollment, key wrapping, grant, network call, TPM, WSL or native executable.
Requires Python 3.10+ and cryptography. CLI output contains digests and counts.
"""
import argparse
import base64
import collections
import hashlib
import json
import math
import re
from datetime import datetime
from pathlib import Path
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa, utils

COMMAND = b"RuntimeGuard/E10/D1/command\0"
RESPONSE = b"RuntimeGuard/E10/D1/response\0"
T_DOMAIN = b"RuntimeGuard/T/P256/v1\0"
ORDER = int("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",16)
REQUIRED_VERIFIER = "63294ae75a9f3848aa87acaed6402611711c1614f3b20b2c20f0fdc181fb4a47"
SIGNER = "feed5a817da1fffad57d1c052ffe9556b6ca186287ac08eb508bd8a57b64cc40"


def check(ok, name):
    if not ok:
        raise ValueError(name)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def wire(obj):
    return json.dumps(obj,sort_keys=True,separators=(",",":"),allow_nan=False).encode()


def gojson(obj):
    text = json.dumps(obj,ensure_ascii=False,sort_keys=True,separators=(",",":"),allow_nan=False)
    for c in "<>&\u2028\u2029":
        text = text.replace(c, "\\u%04x"%ord(c))
    return text.encode()


def digest(obj):
    return sha(wire(obj))


def un64(value):
    binary = base64.b64decode(value,validate=True)
    check(base64.b64encode(binary).decode()==value,"noncanonical base64")
    return binary


def pss():
    return padding.PSS(mgf=padding.MGF1(hashes.SHA256()),salt_length=32)


def strict(data):
    def pairs(xs):
        check(len(xs)==len(dict(xs)),"duplicate JSON key")
        return dict(xs)
    obj = json.loads(data,object_pairs_hook=pairs)
    wire(obj)
    return obj


def number(n):
    check(type(n) is int and 0<=n<=2**53-1,"unsafe native integer")
    return n


def epoch(t):
    if not t or t=="0001-01-01T00:00:00Z":
        return -62135596800
    dt = datetime.fromisoformat(t.replace("Z","+00:00"))
    check(dt.tzinfo is not None, "UTC offset absent")
    return math.floor(dt.timestamp())


def payload(obj):
    """Match operator/pkg/evidence PayloadFromObject and digestP256."""
    spec,s = obj["spec"],obj["status"]
    b = s.get("behavior",{})
    counters = {}
    for k in ("execAllowed","execDenied","fileOpenAllowed","fileOpenDenied","connectAllowed",
              "connectDenied","deviceAccessAllowed","deviceAccessDenied"):
        counters[re.sub("[A-Z]",lambda v:"_"+v[0].lower(),k)] = number(b.get(k,0))
    refs = {}
    for name in ("target","policy"):
        ref = spec[name+"Ref"]
        refs[name+"_ref_name"] = ref["name"]
        refs[name+"_ref_namespace"] = ref.get("namespace","")
    ai = s["agentIntegrity"]
    check(type(ai["digestVerified"]) is bool and type(s.get("lossUnknown",False)) is bool,"native flags")
    sig = s["signature"]
    p = dict(schema_version="runtime-placement-evidence/v1",**refs,decision_id=s["decisionID"],
             decision_hash=s["decisionHash"],policy_hash=s["policyHash"],
             policy_generation=number(s["policyGeneration"]),monitor_id=s["monitorID"],
             node_name=spec["nodeName"],pod_uid=s["podUID"],cgroup_id=s["cgroupID"],
             conformance=s["conformance"],evidence_mode=s["evidenceMode"],
             agent_image_digest=ai["imageDigest"],agent_digest_verified=ai["digestVerified"],
             behavior=counters,evidence_sequence=number(s["evidenceSequence"]),
             drop_count=number(s.get("dropCount",0)),
             events_dropped_since_last_evidence=number(s.get("eventsDroppedSinceLastEvidence",0)),
             monitor_epoch=s["monitorEpoch"],last_heartbeat=number(epoch(s["lastHeartbeat"])),
             hook_set_digest=s["hookSetDigest"],authorization_state=s["authorizationState"],
             last_authorization_sync_unix=number(epoch(s["lastAuthorizationSync"])),
             issued_at=number(epoch(sig["issuedAt"])),expires_at=number(epoch(sig["expiresAt"])))
    if s.get("previousEvidenceDigest"):
        p["previous_evidence_digest"] = s["previousEvidenceDigest"]
    if s.get("trustBinding"):
        p["trust_binding"] = s["trustBinding"]
    if s.get("lossUnknown"):
        p["loss_unknown"] = True
    if s.get("revokedAt") and epoch(s["revokedAt"]) not in (-62135596800,0):
        p["revoked_at_unix"] = number(epoch(s["revokedAt"]))
    return gojson(p)


def native(obj, point, ctx, binding, n, previous):
    s = obj["status"]
    sig = s["signature"]
    check(sig["algorithm"]=="ecdsa-p256-sha256" and sig["keyIdentifier"]==s["monitorID"]
          and s["monitorID"] and s["evidenceSequence"]==n and
          s.get("previousEvidenceDigest","")==previous and s["trustBinding"]==binding and
          s["evidenceMode"]=="real" and s["agentIntegrity"]["digestVerified"] is True,
          "T chain or monitor")
    for a,b in (("UID","podUID"),("Decision","decisionHash"),("Policy","policyHash"),
                ("Generation","policyGeneration"),("Cgroup","cgroupID")):
        check(ctx[a]==s[b] and type(ctx[a]) is type(s[b]), "T identity")
    check(obj["spec"]["nodeName"]==ctx["Node"] and s["monitorEpoch"] and s["hookSetDigest"],
          "T node or epoch")
    body = payload(obj)
    check(sha(body)==sig["payloadDigest"] and re.fullmatch("[0-9a-f]{128}",sig["signature"]),
          "native digest or signature format")
    rs = bytes.fromhex(sig["signature"])
    r,z = int.from_bytes(rs[:32],"big"),int.from_bytes(rs[32:],"big")
    check(0<r<ORDER and 0<z<=ORDER//2,"invalid or high-S T signature")
    point.verify(utils.encode_dss_signature(r,z),T_DOMAIN+body,ec.ECDSA(hashes.SHA256()))
    return sig["payloadDigest"]


def companion(en, q, seq, raw):
    return wire(dict(domain="RuntimeGuard/E10/key-request/v1",session=en["session"],
                challenge=en["challenge"],binding=en["binding"],evidence_commitment=en["evidence"],
                request=q,native_sequence=seq,native_sha256=sha(raw)))


def reject_substitution(pub, signature, message):
    try:
        pub.verify(signature, message, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        return
    raise ValueError("unexpected accepted substitution")


def check_companion(en, q, seq, raw, point, sig):
    point.verify(sig,companion(en,q,seq,raw),ec.ECDSA(hashes.SHA256()))
    tests = {
        "wrong_lot":companion(en,dict(q,lot=q["lot"]%10+1),seq,raw),
        "different_request_sequence":companion(en,dict(q,sequence=q["sequence"]+1),seq,raw),
        "different_tip_sequence":companion(en,q,seq+1,raw),
        "different_report":companion(en,q,seq,raw+b" "),
        "wrong_challenge":companion(dict(en,challenge=sha(en["challenge"].encode())),q,seq,raw)
    }
    for k in ("ID","Recipient","Decision","Policy","UID","Node","Cgroup","Generation","GPU","Assignment"):
        value = en["session"][k]
        alt = value+1 if type(value) is int else ("1" if value[0]!="1" else "0")+value[1:]
        tests["changed_"+k] = companion(dict(en,session=dict(en["session"],**{k:alt})),q,seq,raw)
    for message in tests.values():
        reject_substitution(point,sig,message)
    return list(tests)


class Folder:
    def __init__(self, path):
        self.home = Path(path).resolve(strict=True)
        self.records = {}

    def bytes(self, name):
        p = self.home/name
        check(not p.is_symlink() and p.resolve(strict=True)==p and p.is_file()
              and self.home in p.parents, "file outside Pod capsule")
        byte = p.read_bytes()
        h = sha(byte)
        check(self.records.setdefault(name,h)==h,"file changed during replay")
        return byte

    def obj(self, name):
        return strict(self.bytes(name))

    def fixed(self, name):
        data = self.bytes(name)
        obj = strict(data)
        check(wire(obj)==data,"noncanonical frame")
        return obj

    def inventory(self, folder, pattern, names):
        files = {f.name for f in (self.home/folder).glob(pattern)}
        check(files==set(names),"missing, duplicate or unaccounted file "+pattern)


def frames(src, command, recipient, ctx_hash, deadline):
    def tx(i, op):
        packet = src.fixed(f"transaction/tx-e10-{ctx_hash}-{i}.json")
        body = packet["body"]
        check(set(packet)=={"signature","body"} and set(body)=={"context","index","issued","data"} and
              body["context"]==ctx_hash and type(body["index"]) is int and body["index"]==i and
              type(body["issued"]) is int and 0<body["issued"]<deadline and
              body["data"]["op"]==op, "command scope")
        command.verify(un64(packet["signature"]),COMMAND+wire(body))
        return body["data"],digest(body)

    def rx(i, request):
        packet = src.fixed(f"transaction/rx-{i:04d}")
        body = packet["body"]
        check(set(packet)=={"signature","body"} and set(body)=={"context","index","command","result"} and
              body["context"]==ctx_hash and type(body["index"]) is int and body["index"]==i and
              body["command"]==request, "receipt scope")
        recipient.verify(un64(packet["signature"]),RESPONSE+wire(body),pss(),hashes.SHA256())
        return body["result"]
    return tx,rx


def replay(root, command_pin=None, enrollment_pin=None, platform=False):
    src = Folder(root)
    close = src.obj("transaction/close")
    check(close["event"]=="closed" and type(close["processed"]) is int and
          1<=close["processed"]<=20 and type(close["refused"]) is bool,"unclosed work")
    for name in ("removed-00.json","removed-01.json"):
        src.obj(name)
    check(src.obj("corroborated")["cuda_nvml_assignment"] is True and
          src.obj("comparison.json")["numerical_controls"]==4,"missing baseline checks")
    active = src.obj("active")
    pod = src.obj("pod-record")
    expected = src.obj("transaction/expected")
    slot = src.obj("transaction/spec")
    check(slot["engine"]=="vllm","wrong engine")
    sessions = src.obj("transaction/enrolled")
    plan = expected["e10"]
    schedule = src.obj("e10-broker/schedule.json")
    rows = plan["schedule"]
    count = close["processed"]
    check(rows==slot["rows"]==schedule["rows"] and schedule["plan"]==plan and
          1<=count<=len(rows)<=20 and (close["refused"] or count==len(rows)), "schedule drift")
    command_bytes = src.bytes("transaction/verifier-pub")
    command = ed25519.Ed25519PublicKey.from_public_bytes(command_bytes)
    enroll_file = src.bytes("e10-broker/enrollment.json")
    record = strict(enroll_file)
    check(command_pin is None or sha(command_bytes)==command_pin,"command pin")
    check(enrollment_pin is None or sha(enroll_file)==enrollment_pin,"enrollment pin")
    check(record["signer"]==SIGNER,"signer provenance")
    en = record["enrollment"]
    ctx = en["session"]
    check(en["challenge"]==sha(json.dumps(dict(Domain="RuntimeGuard/session/v1",
          Session=src.obj("expected")["Verifier"]["Session"]), separators=(",",":")).encode()),
          "initial quote challenge")
    auth = src.obj("external")
    check(ctx==src.obj("expected")["Verifier"]["Session"] and
          en["binding"]==auth["Binding"] and en["evidence"]==auth["Evidence"] and
          en["challenge"]==auth["Challenge"] and ctx["KeyName"]==auth["KeyName"] and
          ctx["Assignment"]==auth["Assignment"] and auth["may_release"] is False,
          "mismatched enrollment")
    check(ctx["ID"]==record["session"]==sessions["session"]==expected["session"]==auth["Session"] and
          sessions["uid"]==ctx["UID"]==pod["uid"] and ctx["Node"]==pod["node"] and
          re.fullmatch("[a-f0-9-]{36}",ctx["UID"]), "wrong Pod")
    der = un64(plan["recipient"])
    check(sessions["recipient"]==record["recipient"]==plan["recipient"] and
          sha(der)==ctx["Recipient"], "recipient identity")
    recipient = serialization.load_der_public_key(der)
    check(isinstance(recipient,rsa.RSAPublicKey) and recipient.key_size==3072 and
          recipient.public_numbers().e==65537 and der==recipient.public_bytes(
          serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo),"recipient type")
    check(active["spec"]["enforcementMode"]=="enforce" and active["metadata"]["generation"]==ctx["Generation"]
          and active["spec"]["binding"]["podUID"]==ctx["UID"] and
          active["spec"]["derivation"]["policyHash"]==ctx["Policy"] and
          active["spec"]["derivation"]["decisionHash"]==ctx["Decision"] and
          active["status"]["appliedCgroupIDs"]==[ctx["Cgroup"]], "P binding")
    point = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(),bytes.fromhex(record["point"]))
    if platform:
        from platform_check import validate
        validate(src,record)
    tx,rx = frames(src,command,recipient,digest(expected),plan["deadline"])
    ready = rx(0,None)
    check(ready==src.obj("transaction/ready") and ready["event"]=="ready" and
          ready["slots"]==len(rows) and ready["sentinel"]==digest(src.obj("result")), "readiness")
    check(src.obj("result")["engine"]=="vllm","sentinel engine")
    archive = "archive/"+ctx["UID"]
    files = sorted((src.home/archive).glob("*.published.json"))
    check(0<len(files)<=100000,"missing or oversized archive")
    for typ in ("prepared","published"):
        src.inventory(archive,"*."+typ+".json",(f"{n:020d}.{typ}.json" for n in range(1,len(files)+1)))
    previous = ""
    epoch_id = None
    reports = {}
    for n in range(1,len(files)+1):
        path = f"{archive}/{n:020d}"
        data = src.bytes(path+".published.json")
        obj = strict(data)
        prepared = src.obj(path+".prepared.json")
        check(all(obj[key]==prepared[key] for key in ("spec","status")),"prepared versus published")
        previous = native(obj,point,ctx,en["binding"],n,previous)
        s = obj["status"]
        check(epoch_id in (None,s["monitorEpoch"]),"changed monitor epoch")
        epoch_id = s["monitorEpoch"]
        reports[n] = (s,data)
    ctr = collections.Counter()
    negatives = collections.Counter()
    txids,nonces,requested,guards = set(),set(),set(),set()
    last_guard = 0
    tip = digest([])
    observations = []
    boxes = {}
    for i, row in enumerate(rows[:count]):
        n = i+1
        arm,lot = row["arm"],row["lot"]
        check(type(lot) is int and 1<=lot<=10 and arm in ("guard","control") and
              (arm,lot) not in requested,"duplicate or unknown slot")
        requested.add((arm,lot))
        ctr[arm] += 1
        prefix = f"e10-broker/{i:03d}"
        q = src.fixed(prefix+".request")
        request_id = digest(q)
        check(set(q)=={"session","sequence","lot","arm","nonce","box_digest"} and
              q["arm"]==arm and q["lot"]==lot and q["session"]==ctx["ID"] and
              q["sequence"]==ctr[arm] and type(q["sequence"]) is int and type(q["lot"]) is int and
              re.fullmatch("[0-9a-f]{64}",q["nonce"]) and q["nonce"] not in (ctx["Nonce"],en["challenge"])
              and q["nonce"] not in nonces and request_id not in txids,"unexpected request")
        nonces.add(q["nonce"])
        txids.add(request_id)
        if arm not in boxes:
            boxes[arm] = src.obj(f"e10-broker/{arm}-encrypted.json")
        box = boxes[arm][str(lot)]
        check(digest(box)==q["box_digest"] and box["aad"]["batch"]==lot and
              len(box["aad"]["ids"])==len(set(box["aad"]["ids"]))==10,"box substitution")
        begin = src.obj(f"transaction/begin-{n:02d}")
        reserve = src.obj(prefix+".reserved")
        check(begin["row"]==row and reserve["arm"]==arm and reserve["lot"]==lot,
              "pre-execution reservation")
        seq = begin["tip"]
        check(type(seq) is int and seq in reports,"missing measured tip")
        s,report = reports[seq]
        check(begin["sha"]==reserve["native_tip"]==sha(report), "tip mismatch")
        prove,msg = tx(2*n-1,"prove")
        check(prove==dict(op="prove",request=q),"challenge drift")
        proof = rx(2*n-1,msg)
        check(proof["event"]=="proof" and proof["id"]==request_id and
              proof["pop"]==src.obj(prefix+".possession")["signature"], "possession drift")
        recipient.verify(un64(proof["pop"]),wire(q),pss(),hashes.SHA256())
        if arm=="guard":
            check(seq>last_guard,"T reuse")
            last_guard = seq
            guards.add(f"host-{i:03d}.json")
            host = src.fixed(f"e10-broker/host-{i:03d}.json")
            check(host["input"]==dict(Request=q,ReportSequence=seq) and host["profile"]==reserve["profile"]
                  and host["answer"]["native_sha256"]==sha(report) and
                  host["start_ns"]<=host["end_ns"],"host signature record")
            negatives.update(check_companion(en,q,seq,report,point,un64(host["answer"]["signature"])))
        data,msg = tx(2*n,"deliver")
        archived = src.obj(prefix+".reply")
        reply = archived["reply"]
        verdict = reply["verdict"]
        ok = reply["delivered"]
        check(type(ok) is bool and type(verdict["valid"]) is bool and
              type(verdict["authorized_and_compliant"]) is bool and
              reply["id"]==request_id and ok==("wrapped" in reply)==(verdict["reason"]=="grant") and
              data==dict(op="deliver",request=q,reply=reply,box=box if ok else None),
              "delivery frame drift")
        if ok:
            check(verdict["valid"] and verdict["authorized_and_compliant"] and
                  len(un64(reply["wrapped"]))==384,"unexpected permission")
        if arm=="guard":
            check(verdict["signature_verified"] is True and verdict["report_sequence"]==seq,
                  "missing native signature verdict")
            if ok:
                check(s["conformance"]=="conform" and s["authorizationState"]=="authorized" and
                      not s.get("lossUnknown",False) and s.get("eventsDroppedSinceLastEvidence",0)==0,
                      "release on adverse evidence")
        else:
            check(verdict["signature_verified"] is False and
                  verdict["scope"]=="recipient-and-decision-only","control semantics")
        result = rx(2*n,msg)
        batch = src.obj(f"transaction/batch-{n:02d}")
        check(result==batch["data"] and result["id"]==request_id and result["event"]=="batch" and
              result["begin_ns"]<=result["end_ns"] and result["delivered"] is ok and
              result["decrypted"] is ok and all(result[k]==q[k] for k in ("arm","lot","sequence")) and
              all(result[k]==verdict[k] for k in ("valid","authorized_and_compliant","reason")),
              "receipt mismatch")
        if ok:
            check([o["id"] for o in result["outputs"]]==box["aad"]["ids"] and
                  result["begin_ns"]<=result["unwrap_start_ns"]<=result["decrypt_end_ns"]<=result["end_ns"],
                  "missing or reordered result")
            ctr["outputs"]+=10
        else:
            check(n==count and close["refused"] and result["outputs"]==[] and "unwrap_start_ns" not in result,
                  "invalid refusal")
        tip = digest([tip,result])
        observations.append(dict(request_sha256=request_id,native_sha256=sha(report),sequence=seq,
                            arm=arm,lot=lot,observed_delivery=ok,reason=verdict["reason"],
                            receipt_sha256=digest(result),valid=verdict["valid"],
                            authorized_and_compliant=verdict["authorized_and_compliant"]))
    index = 2*count+1
    data,msg = tx(index,"close")
    check(data=={"op":"close"} and rx(index,msg)==close==dict(event="closed",processed=count,
          chain=tip,refused=not observations[-1]["observed_delivery"]), "closure mismatch")
    src.inventory("transaction","rx-*",(f"rx-{i:04d}" for i in range(index+1)))
    src.inventory("transaction","tx-*",(f"tx-e10-{digest(expected)}-{i}.json" for i in range(1,index+1)))
    src.inventory("transaction","batch-*",(f"batch-{n:02d}" for n in range(1,count+1)))
    src.inventory("e10-broker","host-*.json",guards)
    for k in ("request","reserved","reply","possession"):
        src.inventory("e10-broker","*."+k,(f"{i:03d}.{k}" for i in range(count)))
    return dict(schema="rg-e10-d1-offline-v1",historical_only=True,may_release=False,
                new_hardware_runs=0,keys_released=0,physical_denials_proved=0,
                externally_pinned=bool(command_pin and enrollment_pin),
                command_sha256=sha(command_bytes),enrollment_sha256=sha(enroll_file),
                platform_signatures_checked=platform, native_signatures=len(files),
                signed_commands=index,signed_responses=index+1,companion_signatures=ctr["guard"],
                control_rows=ctr["control"],proofs_of_possession=count,outputs=ctr["outputs"],
                refused=close["refused"],failed_substitutions=dict(negatives),
                records_sha256=digest(src.records),observations=observations)


if __name__=="__main__":
    p = argparse.ArgumentParser()
    p.add_argument("pod",type=Path)
    p.add_argument("--command-pin")
    p.add_argument("--enrollment-pin")
    p.add_argument("--platform",action="store_true")
    args = p.parse_args()
    print(wire(replay(args.pod,args.command_pin,args.enrollment_pin,args.platform)).decode())
