"""Supplementary read-only exporter stream. Retain the D1 study policy events only."""
import gzip,json,os,shlex,time,sys
from pathlib import Path
import transport as t
from design import encode,need,request

def capture(root,folder,side):
    plan=json.loads((folder/"plan.json").read_bytes())
    need(plan==request("tetragon",plan["kind"],"study",folder.name) and side in ("first","second"),"stream")
    node=plan[side]
    pod=json.loads((folder/"peer-agents.json").read_bytes())[node+"/tetragon"]["name"]
    dest=folder/("stream-"+side+".json.gz")
    start=time.time()
    cmd="timeout 65s "+t.K+"-n kube-system logs "+shlex.quote(pod)+" -c export-stdout --since=30s --follow"
    data=t.ssh(t.PILOT,cmd,timeout=95,measurement=True)
    records=[]
    policy="d1-"+folder.name
    for line in data["stdout"].splitlines():
        if policy.encode() not in line:
            continue
        row=json.loads(line)
        obj=row.get("process_lsm",{})
        p=obj.get("process",{}).get("pod",{})
        if obj.get("policy_name")==policy and p.get("namespace")==plan["namespace"] and p.get("name") in plan["names"]:
            records.append(row)
    result=dict(node=node,pod=pod,start=start,end=time.time(),rc=data["rc"],events=records)
    tmp=dest.with_suffix(".part")
    with tmp.open("xb") as f:
        f.write(gzip.compress(encode(result)+b"\n",mtime=0))
    tmp.rename(dest)
    print(folder.name,side,len(records),data["rc"],flush=True)

if __name__=="__main__":
    root=Path(os.environ["D1_PUB"])/"sessions"/Path(os.environ["D1_PRIVATE"]).name
    try:
        capture(root,root/"attempts"/sys.argv[1],sys.argv[2])
    finally:
        t.close()
