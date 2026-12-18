"""Redacted commissioning view. Run only on a protected copy of the external ledger."""
import json, hashlib, sys, re, struct
from pathlib import Path
from datetime import datetime
import base64

def need(v):
    if not v:
        raise ValueError("inconsistent commissioning ledger")

def read(p):
    return json.loads(p.read_bytes())

def sha(b):
    return hashlib.sha256(b).hexdigest()

def tag(s):
    return sha(s.encode())

def fingerprint(p):
    return sha(p.read_bytes())

def one(w):
    ob=read(w/"observation")
    m=read(w/"mapping")
    uid=ob["UID"]
    leaf=int(ob["Cgroup"])
    arm=w.name.split("-")[0]
    need(arm in ("grant","withhold"))
    tok=read(w/"token")["payload"]
    gpu=tok["gpu_access_request"]
    need(read(w/"last.json")==ob and ob["ContainerDeviceObserved"] and ob["RestartCount"]==0)
    need(m["UID"]==uid==tok["pod_uid"] and ob["GPU"]==m["GPU"]==tok["gpu_identity"])
    need(ob["Image"]==tok["image_digest"] and m["Image"]==ob["Image"].split("@sha256:")[1])
    need(all(ob[x].endswith(m["Image"]) for x in ("ImageID","CRIImage")))
    need(m["Container"]==ob["ContainerID"] and m["Cgroup"]==str(leaf) and m["PID"]==ob["PID"])
    need(fingerprint(w/"mapping")==gpu["assignment_sha256"]==read(w/"external")["Assignment"])
    need(fingerprint(w/"before.json")==fingerprint(w/"after.json")==read(w/"req")["digest"])
    need(read(w/"req")["previous"]==fingerprint(w/"transaction-confirm"))
    need(read(w/"transaction-confirm")["body"]["request"]["previous"]==fingerprint(w/"transaction-prepare"))
    need(read(w/"release")["body"]["request"]==read(w/"req"))
    p=read(w/"active")
    st=p["status"]
    need(st["appliedCgroupIDs"]==[str(leaf)] and p["spec"]["enforcementMode"]=="enforce")
    need(any(c["type"]=="EnforcementReady" and c["status"]=="True" for c in st["conditions"]))
    gen=st["appliedPolicyGeneration"]
    need(gen==p["metadata"]["generation"])
    h=p["spec"]["derivation"]
    need(read(w/"with-T")["T"]==read(w/"pre-T.json"))
    reports=[]
    for phase in ("pre-T","post-T"):
        t=read(w/(phase+".json"))["status"]
        verdict=read(w/(phase+"-verdict"))
        need(t["cgroupID"]==str(leaf) and t["podUID"]==uid and t["policyGeneration"]==gen and t["evidenceMode"]=="real")
        need(t["policyHash"]==h["policyHash"] and t["decisionHash"]==h["decisionHash"])
        need(t["trustBinding"]==read(w/"external")["Binding"] and t["agentIntegrity"]["digestVerified"])
        need(not t.get("lossUnknown") and not t.get("eventsDroppedSinceLastEvidence") and verdict["valid"])
        reports.append(dict(sequence=t["evidenceSequence"],algorithm=t["signature"]["algorithm"],signed_payload_digest=t["signature"]["payloadDigest"],
          valid=verdict["valid"],authorized_and_compliant=verdict["authorized_and_compliant"],conformance=t["conformance"],
          allow_count=t["behavior"].get("deviceAccessAllowed",0),deny_count=t["behavior"].get("deviceAccessDenied",0)))
    result=read(w/"result.json")
    event,=read(w/"events")
    need(event[1:4]==[leaf,m["PID"],m["PID"]] and event[4]==1)
    need(result["begin"]<=event[0]<=result["end"] and result["major"]==195 and result["minor"]==0)
    need(read(w/"before.json")["config"]["formatted"]["value"]["deny_override"]==0)
    return dict(control=w.name,arm=arm,pod_uid_sha256=tag(uid),container_sha256=tag(m["Container"]),boot_sha256=tag(m["Boot"]),
       gpu_sha256=tag(m["GPU"]),ueid_sha256=tag(m["UEID"]),image=ob["Image"],agent=t["agentIntegrity"]["imageDigest"],
       cgroup=leaf,host_pid=m["PID"],host_tid=event[3],generation=gen,decision_hash=h["decisionHash"],policy_hash=h["policyHash"],
       assignment=gpu["assignment_sha256"],device_permissions=gpu["allowed_device_paths"],mode=event[4],
       event_ns=event[0],decision=event[5],result=result,reports=reports,private_sha256={k:fingerprint(w/k) for k in
       ("observation","last.json","mapping","token","active","before.json","after.json","result.json","events","pre-T.json",
        "post-T.json","pre-T-verdict","post-T-verdict","agent","external","with-T","permit","release","transaction-prepare",
        "transaction-confirm","record","enrollment","bundle","nras/response.json","nras/jwks.json","verifier","checked-T")})

def project(d):
    events=[json.loads(line) for line in (d/"events.jsonl").read_text().splitlines()]
    names=[e["name"] for e in events if e["event"]=="begin"]
    need(set(names)==set(w.name for w in d.glob("*-*") if (w/"manifest").exists()))
    controls=[one(d/name) for name in names]
    need(len(names)==len(set(names))==len(controls)==2)
    a,b=controls
    need(all(a[k]==b[k] for k in ("ueid_sha256","gpu_sha256","agent","boot_sha256","image")))
    need(all(a[k]!=b[k] for k in ("pod_uid_sha256","container_sha256","cgroup","host_pid")))
    snapshots=read(d/"archive-closed-cgroup_configs.json")
    need(all(x["formatted"]["value"]["deny_override"]==1 for x in snapshots))
    links=read(d/"archive-closed-links.json")
    attached={x["prog_id"] for x in links if "prog_id" in x}
    progs=read(d/"archive-closed-prog.json")
    evidence={p["name"]:dict(id=p["id"],attached=p["id"] in attached) for p in progs if p["type"]=="lsm"}
    live={}
    for pod in read(d/"archive-closed-pods.json")["items"]:
        st,=pod["status"]["containerStatuses"]
        name=st["name"]
        need(st["ready"] and not st["restartCount"])
        raw=(d/("exe-"+name+".out")).read_text()
        need(st["containerID"].split("://")[1] in raw)
        live[name]=dict(binary_sha256=raw.split()[0],reported_image=st["imageID"],intended_image=pod["spec"]["containers"][0]["image"],restarts=st["restartCount"])
    need(not read(d/"archive-closed-workloads.json")["items"])
    previous=[st for p in read(d/"archive-failed-pods.json")["items"] for st in p["status"]["containerStatuses"] if st["name"]=="agent"]
    closed=events[-1]
    need(closed["event"]=="off" and read(d/"view.json")["status"]==closed["state"]=="PowerState/deallocated")
    runtime=read(d/"lease.json")
    return dict(stage="A3",profile="device-only",model_executed=False,hardware_experiment_count=0,controls=controls,
      software=live,attached_programs=evidence,failed_build_restart_count=previous[0]["restartCount"],
      kernel=(d/"archive-kernel").read_text().strip(),driver=(d/"archive-gpu-driver").read_text().strip(),
      confidential=(d/"archive-cc").read_text().strip(),ready=(d/"archive-ready").read_text().strip(),
      final_maps={n:len(read(d/("archive-closed-"+n+".json"))) for n in ("file_rules","net_rules","exec_rules","cgroup_configs")},
      deny_override_ids=sorted(x["formatted"]["key"] for x in snapshots),start=events[0]["at"],off=closed["at"],confirmation=read(d/"view.json"),
      seconds=closed["seconds"],hourly_usd=runtime["per_hour"],compute_usd=closed["computeUSD"],
      milestones=[e for e in events if e["event"] in ("power","abi-observed","abi-transferred","abi-rollout","D-P",
           "attested","policy-applied","T","verdict","device-result","running-binaries-verified","closing","off")],
      private_sha256={k:fingerprint(d/k) for k in ("archive-closed-links.json","archive-closed-maps.json","archive-closed-cgroup_configs.json",
        "archive-load1","archive-failed-pods.json","archive-closed-pods.json","archive-closed-prog.json","archive-closed-workloads.json",
        "archive-aliased-abi4","cri-agent.out","cri-manager.out","exe-agent.out","exe-manager.out","closure.out","events.jsonl","view.json","prototype.out")})
if __name__=="__main__":
    print(json.dumps(project(Path(sys.argv[1])),indent=2,sort_keys=True))
