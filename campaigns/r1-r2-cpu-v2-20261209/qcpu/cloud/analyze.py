"""Replay both scopes and the negative public-key control from closed exports."""
import hashlib
import json
from pathlib import Path
import sys
import tempfile

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parents[1]/"scripts"))
from appraise_evidence import evidence_policy_key, policy_key, record_chain, verify

def check(ok, reason):
    if not ok:
        raise ValueError(reason)

def load(p):
    return json.loads(p.read_bytes())

def read(p):
    check(p.read_bytes().endswith(b"\n"),"Unterminated stream")
    return [json.loads(x) for x in p.read_bytes().splitlines()]

def inspect(d,other,tool,work):
    info=load(d/"scope.json")
    pod=load(d/"pod.json")
    applied=load(d/"applied.json")
    uid=pod["uid"]
    node=info["node"]
    ns=info["namespace"]
    check(node==pod["node"]==d.name and
          pod["image"]==load(HERE.parent/"images.json")["busybox"],"Fixture identity")
    st=applied["status"]
    check(st["evidenceMode"]=="real" and st["verificationStatus"]=="Verified"
          and st["appliedPolicyGeneration"]==applied["metadata"]["generation"]
          and st["appliedNodeName"]==node and st["decision"]=="active"
          and applied["spec"]["enforcementMode"]=="enforce"
          and applied["spec"]["binding"]["podUID"]==uid
          and applied["spec"]["fileAccess"]["deniedPathPrefixes"]==["/validation/pilot.txt"],"Policy")
    phases={}
    for phase in ("before","protected","allowed"):
        data=load(d/(phase+".json"))
        call=data["probe"]
        witness=data["witness"]
        r=json.loads(call["stdout"])
        permitted=phase!="protected"
        target="/validation/"+("allowed.txt" if phase=="allowed" else "pilot.txt")
        check(call["exit"]==0 and r["op"]=="file" and r["target"]==target,"Operation")
        check(r["success"]==permitted and r["errno_is_eperm"]!=permitted
              and r["side_effect_observed"]==permitted,"Probe effect")
        if permitted:
            check(witness["exit"]==0 and witness["stdout"]=="RuntimeGuard Azure policy fixture\n","Read")
        else:
            check(witness["exit"]!=0 and not witness["stdout"] and target in witness["stderr"]
                  and "Operation not permitted" in witness["stderr"],"Refusal")
        phases[phase]=dict(success=r["success"],eperm=r["errno_is_eperm"],
                           bytes_read=len(witness["stdout"].encode()))
    prefix=load(d/"checkpoint.json")
    resume=load(d/"resume.json")
    check(prefix["service"] and prefix["service"]==resume["service"] and resume["reader_exit"]!=0,"Recovery")
    check(set(prefix["streams"])=={"policy","evidence","verdicts"},"Missing checkpoint")
    for label,idx in prefix["streams"].items():
        raw=(d/(label+".jsonl")).read_bytes()
        check(idx["size"]>0 and hashlib.sha256(raw[:idx["size"]]).hexdigest()==idx["sha256"]
              and len(raw)>idx["size"],"Resume prefix")
        check(hashlib.sha256(raw).hexdigest()==load(d.parents[1]/"export-sha256.json")[node][label+".jsonl"],
              "Remote hash mismatch")
    ev,pol,ver=[read(d/(tag+".jsonl")) for tag in ("evidence","policy","verdicts")]
    for stream in (ev,pol):
        check(stream[0]["type"]=="LIST_START" and stream[-1]["type"]=="COLLECTION_STOPPED"
              and all(x["type"] not in ("WATCH_GAP","WATCH_ERROR","COLLECTION_STOPPED") for x in stream[:-1]),
              "Watch failure")
    check(ver[0]["event"]=="live_verifier_started" and ver[0]["policy_namespace"]==ns,"Verifier scope")
    summary=ver[-1]
    check(summary.get("complete") and summary["watch_rows"]==dict(policy=len(pol),evidence=len(ev))
          and summary["missing_policy"]==summary["warnings"]==summary["verifier_errors"]==0,"Closure")
    wanted={i for i,r in enumerate(ev,1) if r.get("object",{}).get("status",{}).get("signature",{}).get("payloadDigest")}
    unsigned={i for i,r in enumerate(ev,1) if r.get("object") and i not in wanted}
    seen=set()
    key=(d/"public.hex").read_text().strip()
    unrelated=(other/"public.hex").read_text().strip()
    check(key!=unrelated,"Shared signer")
    chain={}
    flags=[]
    for row in ver[1:-1]:
        if row.get("status")=="unsigned":
            check(row["evidence_line"] in unsigned,"Unexpected unsigned row")
            unsigned.remove(row["evidence_line"])
            continue
        i=row["evidence_line"]
        j=row["matching_policy_line"]
        check(i in wanted and i not in seen and 1<=j<=len(pol),"Unexpected verdict")
        obj=ev[i-1]["object"]
        policy=pol[j-1]["object"]
        s=obj["status"]
        check(policy_key(applied)==policy_key(policy)==evidence_policy_key(obj)
              and obj["spec"]["policyRef"]==dict(name=info["name"],namespace=ns)
              and obj["spec"]["nodeName"]==node and s["podUID"]==row["pod_uid"]==uid
              and str(s["cgroupID"]) in map(str,st["appliedCgroupIDs"]) and s["evidenceMode"]=="real",
              "UID, generation, node or cgroup mismatch")
        check(row["verification_mode"]=="live_on_pilot" and row["conformance"]==s["conformance"]
              and row["authorization_state"]==s["authorizationState"]=="authorized"
              and row["evidence_sequence"]==s["evidenceSequence"]==len(seen)+1
              and row["payload_digest"]==s["signature"]["payloadDigest"]
              and row["received_utc"]==ev[i-1]["received_utc"]
              and not record_chain(dict(row),obj,chain),"Chain")
        now=row["verification_started_unix_ns"]//10**9
        verdict,code,err=verify(tool,key,work,obj,policy,now)
        check(code==row["verifier_exit"] and err==row["verifier_stderr"]
              and verdict==row["verdict"] and verdict["valid"],"Live verdict mismatch")
        wrong,code,_=verify(tool,unrelated,work,obj,policy,now)
        check(code!=0 and not wrong["valid"] and any(x["name"]=="signature" and not x["passed"]
               for x in wrong["checks"]),"Unrelated key accepted")
        flags.append([s["conformance"],bool(verdict["valid"] and verdict["authorized_and_compliant"])])
        seen.add(i)
    check(not unsigned and wanted==seen and summary["appraised"]==summary["accepted"]==len(seen),"Coverage")
    check(flags[0]==["conform",True] and ["violation",False] in flags,"Missing transition")
    return dict(effects=phases,signed=len(seen),verified=len(seen),unrelated_key_rejected=len(seen),
                journal_rows=dict(policy=len(pol),evidence=len(ev),verdicts=len(ver)),
                unsigned=sum(r.get("status")=="unsigned" for r in ver),
                combined_verdict=flags,complete=True,resumed=True)

def clock(path):
    bounds={}
    for node in load(path):
        rows=node["samples"]
        check(len(rows)==12 and node["synchronized"]=="yes","Clock synchronization")
        check(all(b>a and elapsed>0 for a,t,b,elapsed in rows),"Invalid clock interval")
        a,t,b,_=min(rows,key=lambda x:x[2]-x[0])
        bounds[node["host"]]=dict(lower_ns=t-b,upper_ns=t-a,width_ns=b-a,
                        max_interval_difference_ns=max(abs(b-a-m) for a,t,b,m in rows))
    check(len(bounds)==4,"Missing clocks")
    return bounds

def main(tool,root):
    a,b=[root/("runtimeguard-worker-"+k) for k in ("a","b")]
    with tempfile.TemporaryDirectory() as work:
        result={d.name:inspect(d,other,tool,Path(work)) for d,other in [(a,b),(b,a)]}
    result["clock_bounds"]={n:clock(root/(n+".json")) for n in ("start","end")}
    print(json.dumps(result,indent=2))

if __name__=="__main__":
    main(Path(sys.argv[1]).resolve(strict=True),Path(sys.argv[2]))
