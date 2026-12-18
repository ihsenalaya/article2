"""Public consistency replay of A3. This does not reverify private credentials or hardware."""
import hashlib,json,sys
from pathlib import Path
from datetime import datetime

def check(ok):
    if not ok:
        raise ValueError("A3 consistency failure")

def read(p):
    return json.loads(p.read_bytes())

def replay(root):
    a=read(root/"projection.json")
    idx=read(root/"oci-identities.json")
    builds={"agent":read(root/"corrected-build.json"),"manager":read(root/"initial-images.json")["manager"]}
    for n,b in builds.items():
        live=a["software"][n]
        check(live["intended_image"]==b["image"] and live["binary_sha256"]==b["binary_sha256"] and live["restarts"]==0)
        check(idx[n]["archive_sha256"]==b["archive_sha256"] and live["intended_image"].endswith("@"+idx[n]["manifest"]))
        check(live["reported_image"].endswith("@"+idx[n]["index_sha256"]))
    check("vlen=4" in (root/"hook-prototype.txt").read_text() and "'kernel'" in (root/"hook-prototype.txt").read_text())
    check("r1 + 32" in (root/"lock-disassembly.txt").read_text())
    check("lsm_bpf_lock" in (root/"load-error.txt").read_text())
    check({n for n,p in a["attached_programs"].items() if p["attached"]}=={"lsm_exec","lsm_file_open","lsm_connect"})
    yes,no=a["controls"]
    check([yes["arm"],no["arm"]]==["grant","withhold"])
    check(all(yes[k]==no[k] for k in ("gpu_sha256","ueid_sha256","boot_sha256","agent","image")))
    check(all(yes[k]!=no[k] for k in ("pod_uid_sha256","container_sha256","cgroup","decision_hash","assignment","policy_hash")))
    check(no["device_permissions"]==["/dev/nvidiactl"] and yes["device_permissions"]==no["device_permissions"]+["/dev/nvidia0"])
    for i,x in enumerate((yes,no)):
        r=x["result"]
        check(x["agent"]==builds["agent"]["image"] and x["generation"]>0 and x["mode"]==1)
        check(x["host_tid"]==x["host_pid"]>0 and r["begin"]<=x["event_ns"]<=r["end"])
        check(x["decision"]==i and r["errno"]==i and (r["fd"]==-1 if i else r["fd"]>=0))
        check(r["major"]==195 and r["minor"]==0 and x["private_sha256"]["before.json"]==x["private_sha256"]["after.json"])
        first,last=x["reports"]
        check(first["sequence"]==1 and last["sequence"]>1 and first["authorized_and_compliant"])
        check(first["deny_count"]==first["allow_count"]==0 and last["deny_count"]==i and last["allow_count"]==1-i)
        check(first["valid"] and last["valid"] and last["authorized_and_compliant"]==(i==0))
        check(last["conformance"]==["conform","violation"][i])
        check(x["cgroup"] in a["deny_override_ids"])
        print(x["arm"],"leaf",x["cgroup"],"errno",r["errno"],"T",last["conformance"],"sequence",first["sequence"],"to",last["sequence"])
    check(a["final_maps"]==dict(cgroup_configs=4,file_rules=0,net_rules=0,exec_rules=0))
    check(a["confirmation"]["status"]=="PowerState/deallocated" and a["seconds"]<3600 and a["compute_usd"]<=9)
    check(abs(a["seconds"]*a["hourly_usd"]/3600-a["compute_usd"])<.0001)
    check(abs((datetime.fromisoformat(a["off"])-datetime.fromisoformat(a["start"])).total_seconds()-a["seconds"])<2)
    print("Device controls consistent. Four deny overrides retained. No model or E10.")
if __name__=="__main__":
    replay(Path(sys.argv[1]))
