"""Private cross-file consistency checks. Cryptographic verdicts come from the live verifiers."""
import hashlib
import json

def require(condition):
    if not condition:raise ValueError("unbound proof")
def digest(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()
def get(p):
    return json.loads(p.read_bytes())

def verify(w):
    o=get(w/"observation")
    m=get(w/"mapping")
    ext=get(w/"external")
    signed=get(w/"permit")["Body"]
    policy=get(w/"active")
    d=get(w/"payload")
    s=get(w/"verifier")["Session"]
    pin=get(w/"pin")["leaf"]
    tpm=get(w/"tpm")
    first=get(w/"with-T")
    require(all(first[k]==v for k,v in get(w/"bundle").items()))
    t=first["T"]["status"]
    require(get(w/"expected")["Mapping"]==m)
    require(all(m[k]==o[j] for k,j in (("UID","UID"),("Node","Node"),("PID","PID"),("Container","ContainerID"),
               ("Boot","Boot"),("Cgroup","Cgroup"),("GPU","GPU"),("PodSpecHash","PodSpecHash"))))
    require(ext["Assignment"]==digest(w/"mapping")==pin["AssignmentSHA256"]==s["Assignment"]==
               d["gpu_access_request"]["assignment_sha256"])
    require(signed["Evidence"]==ext["Evidence"]==digest(w/"bundle"))
    require(signed["Challenge"]==ext["Challenge"])
    require(ext["KeyName"]==signed["KeyName"]==tpm["KeyName"]==s["KeyName"])
    require(s["GPU"]==m["GPU"]==pin["GPU"]==d["gpu_identity"])
    require(s["UID"]==m["UID"]==t["podUID"]==d["pod_uid"]==pin["UID"]==policy["spec"]["binding"]["podUID"])
    require(d["pod_spec_hash"]==m["PodSpecHash"]==pin["PodSpecHash"])
    require(int(m["Cgroup"])==int(t["cgroupID"])==int(s["Cgroup"])==int(pin["Cgroup"]))
    require(policy["status"]["appliedCgroupIDs"]==[o["Cgroup"]])
    require(policy["spec"]["enforcementMode"]=="enforce")
    require(t["policyGeneration"]==s["Generation"]==pin["Generation"]==policy["metadata"]["generation"])
    require(s["Policy"]==tpm["Policy"]==t["policyHash"]==signed["Policy"])
    require(s["Decision"]==tpm["Decision"]==t["decisionHash"]==signed["Decision"])
    require(ext["Binding"]==t["trustBinding"]==tpm["Binding"]==signed["Binding"])
    require(ext["hardware_verified"] is False and ext["may_release"] is False)
    fresh=[]
    for f in [w]+sorted(w.glob("reattest-*")):
        if not (f/"external").is_file():continue
        p=get(f/"external")
        require(p["Assignment"]==ext["Assignment"] and p["KeyName"]==ext["KeyName"])
        require(p["Evidence"]==digest(f/"bundle"))
        require(p["Challenge"] not in fresh)
        fresh.append(p["Challenge"])
    return dict(observed_consistency=True,
                proof_count=len(fresh),decision_digest=t["decisionHash"],policy_digest=t["policyHash"],
                binding=t["trustBinding"],assignment=ext["Assignment"],pod_spec_digest=m["PodSpecHash"],
                hardware_verified=ext["hardware_verified"],may_release=ext["may_release"])
