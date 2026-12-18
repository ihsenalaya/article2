"""Public consistency replay. No cloud API and no access to the private ledger."""
import json,sys,hashlib,subprocess,tempfile
from pathlib import Path
from datetime import datetime
here=Path(__file__).resolve().parent
def read(p):
    return json.loads(p.read_bytes())
def check(x):
    if not x: raise ValueError("A4 device projection inconsistent")
def main(root):
    j=read(root/"projection.json")
    builds={"agent":read(root.parent/"H100-install-20261218-A4/build.json"),
            "manager":read(root.parent/"H100-install-20261218-A3/initial-images.json")["manager"]}
    for name,b in builds.items():
        live=j["software"][name]
        check(live["image"]==b["image"] and live["executable"]==b["binary_sha256"] and live["restarts"]==0)
    check(j["software"]["manager"]["observed"]==read(root.parent/"H100-install-20261218-A3/oci-identities.json")["manager"]["index_sha256"])
    check(j["agent_archive_sha256"]==builds["agent"]["archive_sha256"])
    check(set(j["hooks"])=={"lsm_exec","lsm_file_open","lsm_connect"})
    check(j["final"]==dict(exec_rules=0,file_rules=0,net_rules=0,cgroup_configs=0))
    with tempfile.TemporaryDirectory() as tmp:
        dest=Path(tmp)/"controller"
        for script in [here.parent/"H100-activation-20261218-A4/stage_controller.py",here/"early.py",here/"batch.py"]:
            subprocess.run([sys.executable,"-B",script,dest],check=True)
        for k,f in [("pair-start","device_pair.py"),("batch-start","device_batch.py")]:
            check(hashlib.sha256((dest/f).read_bytes()).hexdigest()==j["recorded_sources"][k])
    controls=j["controls"]
    check([(x["collector"],x["arm"]) for x in controls]==[("initial","grant"),("early","grant"),("early","withhold"),("batch","grant"),("batch","withhold")])
    for key in ["control","pod_uid_sha256","container_sha256","cgroup"]:
        check(len({x[key] for x in controls})==5)
    for key in ["gpu_sha256","ueid_sha256","boot_sha256","image","agent"]:
        check(len({x[key] for x in controls})==1)
    for i,x in enumerate(controls):
        deny=x["arm"]=="withhold"
        r=x["result"]
        check(x["agent"]==builds["agent"]["image"] and x["generation"]>0)
        check(x["mode"]==1 and x["decision"]==int(deny) and r["errno"]==int(deny))
        check((r["fd"]==-1 if deny else r["fd"]>=0) and (r["major"],r["minor"])==(195,0))
        check(set(x["device_permissions"])==({"/dev/nvidiactl"} if deny else {"/dev/nvidiactl","/dev/nvidia0"}))
        check(x["host_pid"]==x["host_tid"]>0 and r["begin"]<=x["event_ns"]<=r["end"])
        check(x["private_sha256"]["before.json"]==x["private_sha256"]["after.json"])
        check(x["removal"][-2:]==[j["final"],j["final"]])
        rows=x["chain"]
        check(len(rows)==[6,6,7,6,5][i])
        prev=""
        for n,s in enumerate(rows,1):
            check(s["n"]==n and s["previous"]==prev and s["signature"])
            check(s["live_verified"]==bool(n<=[3,6,6,6,5][i]))
            if s["live_verified"]:check(s["valid_at_issuance"] and 0<=s["live_age_s"]<=15)
            prev=s["digest"]
        first,last=x["reports"]
        for q in (first,last):
            row=rows[q["sequence"]-1]
            check(q["valid"] and row["live_verified"] and row["digest"]==q["signed_payload_digest"])
            check(q["authorized_and_compliant"]==row["live_approved"])
        check(first["sequence"]==1 and first["authorized_and_compliant"] and last["sequence"]>1)
        check(last["authorized_and_compliant"]!=deny and last["deny_count"]==int(deny) and last["allow_count"]==int(not deny))
        check(last["conformance"]==("violation" if deny else "conform"))
        print(x["control"],x["collector"],"errno",r["errno"],"live",sum(s["live_verified"] for s in rows),"/",len(rows),"remaining",sum(x["removal"][-1].values()))
    check(controls[2]["chain"][-1]["authorization"]=="unknown" and not controls[2]["chain"][-1]["valid_at_issuance"])
    check(controls[3]["chain"][-1]["authorization"]=="revoked" and not controls[3]["chain"][-1]["live_approved"])
    check({n for n,rc in j["return_codes"].items() if rc}=={"step-grant","pair-withhold"})
    check(all(j["return_codes"]["batch-"+n]==0 for n in ("grant","withhold","closed")))
    check(j["confirmed"]["status"]=="PowerState/deallocated" and datetime.fromisoformat(j["confirmed"]["at"])>=datetime.fromisoformat(j["off"]))
    check(j["seconds"]<3600 and round(j["seconds"]*j["hourly_usd"]/3600,4)==j["compute_usd"]<=9)
    print("Final pair 2/2, live reports 11/11. H0 inference and E10 not run.")
if __name__=="__main__":
    main(Path(sys.argv[1]))
