"""Assemble the signed D1 device transcript outside the model Pod.

Run after both device probes have been retired and before starting the OCI timer.
This module reads public pins and private evidence but never reads a private key.
"""
import base64
import hashlib
import json
from pathlib import Path
import subprocess
import zlib
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
if __package__:
    from . import device_binding as dev
else:
    import device_binding as dev

need,sha,canon=dev.d1_need,dev.d1_sha,dev.d1_wire
H0 = {
    "transformers":"15df476992c2d070c4d9135ec13d01083df6819da9b3b6879c90b107180ab6a5",
    "vllm":"f45abe1398a1ebcedaa2f2792d657f118826254dc3cee40256abc6f3dde04a6d",
}
VERIFIER = Path.home()/".local/share/runtimeguard/h0-7101769f/controller/bin/verify-evidence"

def read(path):
    def unique(rows):
        need(len(dict(rows))==len(rows),"duplicate field")
        return dict(rows)
    return json.loads(path.read_bytes(),object_pairs_hook=unique)

def point(w):
    area=base64.b64decode(read(w/"bundle")["TPM"]["Public"],validate=True)
    need("000b"+sha(area)==read(w/"external")["KeyName"] and
         area[-68:-66]==area[-34:-32]==b"\0\x20","TPM point")
    return (b"\x04"+area[-66:-34]+area[-32:]).hex()

def report_chain(w,exe,o,ref):
    folder=w/"archive"/o["UID"]
    files=sorted(folder.glob("*.published.json"))
    need(len(files)>=2 and len(files)==len(list(folder.glob("*.verified")))==len(list(folder.glob("*.prepared.json"))),
         "incomplete chain")
    sec=point(w)
    history=[]
    previous=""
    epoch=read(w/"pre-T.json")["status"]["monitorEpoch"]
    for i,f in enumerate(files,1):
        need(f.name==f"{i:020}.published.json","gap")
        item=read(f)
        original=read(folder/f"{i:020}.prepared.json")
        old=read(folder/f"{i:020}.verified")
        s=item["status"]
        need(original["status"]==s and original["spec"]==item["spec"] and
             old["raw"]==sha(f.read_bytes()) and old["valid"] is True and
             s["evidenceSequence"]==i and s["podUID"]==o["UID"] and s["cgroupID"]==o["Cgroup"] and
             s["monitorEpoch"]==epoch and s["evidenceMode"]=="real" and s["trustBinding"]==ref["Binding"] and
             s.get("previousEvidenceDigest","")==previous and not s.get("lossUnknown") and
             not s.get("eventsDroppedSinceLastEvidence") and s["conformance"]!="incomplete","chain integrity")
        # Replay at issuance for archived T only. Live membership also requires the recorded fresh verdict.
        proc=subprocess.run([str(exe),"-evidence-file",str(f),"-policy-file",str(w/"active"),
               "-p256-public-hex",sec,"-trust-binding-sha256",ref["Binding"],"-max-age","15s",
               "-now-unix",str(dev.d1_time(s["signature"]["issuedAt"]))],capture_output=True,timeout=5)
        v=json.loads(proc.stdout)
        need(proc.returncode==0 and v["valid"] is True and
             v["authorized_and_compliant"] is old["authorized_and_compliant"] and
             [c["passed"] for c in v["checks"] if c["name"]=="signature"]==[True],"native signature")
        history.append(dict(status=s,raw=old["raw"],approved=old["authorized_and_compliant"],
                            signature_verified=True,valid=v["valid"],age=old["freshness_seconds"]))
        previous=s["signature"]["payloadDigest"]
    tip,=[x for x in read(w/"tail")["items"] if x.get("status",{}).get("podUID")==o["UID"]]
    need(tip["status"]==history[-1]["status"] and tip["status"]["authorizationState"]=="revoked",
         "missing terminal report")
    result=[]
    for phase in ("pre-T","post-T"):
        s=read(w/(phase+".json"))["status"]
        v=read(w/(phase+"-verdict"))
        record=history[s["evidenceSequence"]-1]
        need(v["valid"] is True and 0<=v["freshness_seconds"]<=15 and
             v["authorized_and_compliant"] is record["approved"] and s==record["status"] and
             [c["passed"] for c in v["checks"] if c["name"]=="signature"]==[True],
             "missing live boundary signature")
        result.append(record)
    return dict(reports=result,reports_checked=len(history),chain_sha256=sha(canon(history)))

def transaction(w,armed,ref):
    previous=None
    for phase in ("prepare","confirm"):
        path=w/("transaction-"+phase)
        frame=read(path)
        b=frame["body"]
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(armed["transport"])).verify(
            bytes.fromhex(frame["signature"]), b"RuntimeGuard/H100/OCI/v1\0"+canon(b))
        req=b["request"]
        need(b["scope"]=="device-only" and b["may_launch_model"] is False and b["may_release_key"] is False and
             b["action"]==armed["action"] and req["previous"]==previous and req["stage"]==phase and
             req["session"]==armed["session"] and req["observed"]==read(w/"req")["observed"] and
             b["binding"]==dict(T=sha((w/"with-T").read_bytes()),binding=ref["Binding"],assignment=ref["Assignment"]),
             "transaction binding")
        previous=sha(path.read_bytes())
    release=read(w/"release")
    body=release["body"]
    need(body["request"]==read(w/"req") and body["request"]["previous"]==previous and
         b["issued"]<=body["issued"]<body["expires"]<=b["expires"]==armed["expiry"],"release order")
    return release

def device(d,arm,exe,base):
    w,=d.glob(arm+"-*")
    need((d/("step-"+arm+".rc")).read_text().strip()=="0" and not (w/"error").exists(),"probe failure")
    o=read(w/"observation")
    pin=read(w/"pin")
    armed=read(w/"armed")
    maps=base["maps"]
    ref=read(w/"external")
    permit=read(w/"permit")["Body"]
    mapping=read(w/"mapping")
    need(read(w/"map-pins")==base and o["Boot"]==base["boot"] and
         read(w/"last.json")==o==armed["observation"] and o["UID"]==armed["uid"] and
         armed["action"]==("H0-device-positive" if arm=="grant" else "H0-device-negative"),
         "device identity")
    need(all((w/f).read_bytes()==(w/("final-"+f)).read_bytes() for f in
             ("before.json","after.json","result.json","last.json")) and
         (w/"before.json").read_bytes()==(w/"after.json").read_bytes(),"readback changed")
    for name in ("file_rules","cgroup_configs"):
        need([row["id"] for row in read(w/"maps") if row["name"]==name]==[maps[name]] and
             armed["maps"][name]==maps[name],"table identity")
    need(read(w/"checked-T")["signatures_consistent"] is True and read(w/"expected")["Mapping"]==mapping and
         all(mapping[k]==o[k] for k in ("UID","GPU","Node","PID","Boot","PodSpecHash","RuntimeClass","Cgroup")) and
         mapping["Container"]==o["ContainerID"] and mapping["Name"]==o["Container"] and
         permit["Leaf"]==pin["leaf"] and permit["Binding"]==ref["Binding"] and
         permit["Session"]==armed["session"]==ref["Session"] and
         ref["Assignment"]==pin["leaf"]["AssignmentSHA256"] and
         ref["Assignment"]==sha(json.dumps(mapping,separators=(",",":"),ensure_ascii=False).encode()) and
         sha(bytes.fromhex(armed["release"]))==read(w/"expected")["Verifier"]["Session"]["Recipient"],
         "assignment mismatch")
    pod=read(w/"final-pod")
    status,=pod["status"]["containerStatuses"]
    need(pod["metadata"]["uid"]==o["UID"] and status["restartCount"]==0 and
         status["containerID"].split("://")[-1]==o["ContainerID"],"Pod drift")
    decision=read(w/"final-decision")
    policy=read(w/"active")
    final,=[x for x in read(w/"final-policy")["items"] if x["metadata"]["uid"]==policy["metadata"]["uid"]]
    need(final["spec"]==policy["spec"] and final["metadata"]["generation"]==policy["metadata"]["generation"] and
         decision["metadata"]["name"]==pin["decision"]["name"] and decision["status"]["decision"]=="allow" and
         decision["spec"]["targetRef"]["name"]==o["Pod"],"policy drift")
    effect=read(w/"result.json")
    events=[]
    for line in (w/"agent").read_text().splitlines():
        if line.startswith("H0_DEVICE ") and line.endswith(" /dev/nvidia0"):
            t,leaf,pid,tid,mode,verdict=map(int,line.split()[1:7])
            if leaf==int(o["Cgroup"]) and pid==tid==o["PID"] and effect["begin"]<=t<=effect["end"]:
                events.append([t,leaf,pid,tid,mode,verdict])
    event,=events
    need(events==read(w/"events"),"event substitution")
    removed=[read(p) for p in sorted(w.glob("removed-*.json"))]
    need(removed and not any(removed[-1].values()),"unclean final readback")
    packed=dict(pin=pin,observation=o,release=transaction(w,armed,ref),policy=policy,
                token=(w/"token").read_text(),paths=policy["spec"]["deviceAccess"]["allowedDevicePaths"],
                snap=(w/"before.json").read_text(),effect=effect,event=event,binding=ref["Binding"],
                maps=maps,clean=removed,**report_chain(w,exe,o,ref))
    return packed,armed["release"]

def bundle(d,prior,*,verifier=VERIFIER):
    d,prior=Path(d),Path(prior)
    need(sha(verifier.read_bytes())==dev.D1_VERIFIER,"verifier drift")
    base=read(d/"archive-opened-identity")
    need(read(d/"device-qualified")=={"pass":True,"maps":base["maps"]},"controls not complete")
    controls={}
    keys=set()
    for arm in ("grant","withhold"):
        controls[arm],key=device(d,arm,verifier,base)
        keys.add(key)
    release,=keys
    raw=canon(controls)
    need(len(raw)<=dev.D1_MAX_CONTROL,"device transcript too large")
    ctx=dict(device_binding=dict(release=release,control_sha256=sha(raw),maps=base["maps"],
                                  reports_verifier=dev.D1_VERIFIER))
    body=dict(device_test=base64.b64encode(zlib.compress(raw,9)).decode())
    for arm,key in (("transformers","h0_reference"),("vllm","h0_vllm")):
        path,=prior.glob(arm+"-*/result")
        need(sha(path.read_bytes())==H0[arm],"wrong A11 numerical reference")
        body[key]=read(path)
    need(len(canon([ctx,body]))<32768,"control attachment too large")
    return ctx,body

def frame_check(frame):
    need(len(canon(frame))+1<=65536,"relay frame too large")
