"""Summarise the two protected allocation records, preserving the verification boundaries."""
from pathlib import Path
import hashlib, json, sys
from verify_pod_local import verify, need

def project(folder):
    def hashes(p):
        return {name:hashlib.sha256((p/name).read_bytes()).hexdigest() for name in
                ("created.json","pod.json","pod-end.json","cri.json","cgroup","cgroup-end",
                 "checkpoint","pod.log","cleanup")}
    def load(f):
        return json.loads(f.read_bytes())
    pods=sorted(folder.glob("rg-cuda-*"), key=lambda p:load(p/"created.json")["metadata"]["creationTimestamp"])
    need(len(pods)==2,"pod_count")
    identities, ids, leaves, rows = set(),set(),set(),[]
    for i,p in enumerate(pods,1):
        outcome=verify(p)
        first,last,created=(load(p/f) for f in ("pod.json","pod-end.json","created.json"))
        uid=first["metadata"]["uid"]
        cid=first["status"]["containerStatuses"][0]["containerID"]
        need(uid==created["metadata"]["uid"]==last["metadata"]["uid"],"UID")
        end=last["status"]["containerStatuses"][0]
        need(cid==end["containerID"] and end["restartCount"]==0 and last["status"]["phase"]=="Running","CRI")
        cg=(p/"cgroup").read_bytes()
        need(cg==(p/"cgroup-end").read_bytes(),"leaf")
        need((p/"cleanup").read_text().endswith("CLEAN\n"),"cleanup")
        identities.add(uid)
        ids.add(cid)
        leaves.add(int(cg.splitlines()[1]))
        log=load(p/"pod.log")
        need(log.pop("uuid_sha256")==load(folder/"gpu-direct.json")["uuid_sha256"],"capture helper association")
        rows.append(dict(index=i,created=created["metadata"]["creationTimestamp"],verified=outcome,
                         endpoint_identity_equal=True,namespace_deleted=True,
                         host_uuid_agrees_with_capture_helper=True,cuda=log,private_hashes=hashes(p)))
    need(len(identities)==len(ids)==len(leaves)==2,"distinct applications")
    need((folder/"after-pods.checkpoint").read_bytes()==(pods[1]/"checkpoint").read_bytes(),"last checkpoint")
    return dict(pods=rows,distinct_uids_containers_and_leaves=True,last_disk_entry_persisted=True,
                hardware_binding_proven=False,model_runs=0)
if __name__=="__main__":
    print(json.dumps(project(Path(sys.argv[1])),indent=2,sort_keys=True))
