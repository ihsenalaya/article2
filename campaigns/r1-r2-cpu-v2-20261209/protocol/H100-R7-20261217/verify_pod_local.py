#!/usr/bin/env python3
"""Offline check of six private K3s CUDA snapshots. Does not perform attestation."""
import hashlib
import json
from pathlib import Path
import re
import sys

IMAGE = "docker.io/library/python@sha256:1475c4f5b6bcb7d35e57661d6f5d7429ec4041275633c15f2b49350ac898276d"
PTX = "1fd9f0c4958b8b57a9900926924437bd001947944b77bb67bb00b44786389699"
UUID = r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}"
RESOURCE = "nvidia.com/gpu"
BASE = dict(attestation_verified=False, process_continuity_verified=False,
            runtimeguard_enforcement_verified=False, admission=False)


class Refusal(Exception):
    pass


def need(ok,reason):
    if not ok:
        raise Refusal(reason)


def parse(text):
    def pairs(items):
        need(len(dict(items))==len(items),"duplicate_json_key")
        return dict(items)
    def invalid(_):
        raise Refusal("invalid_json_number")
    return json.loads(text,object_pairs_hook=pairs,parse_constant=invalid)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def exact_number(value,n):
    return type(value) is int and value==n


def image_id(value):
    expected=IMAGE.split("@")[1]
    return value in (expected,IMAGE,"python@"+expected,"library/python@"+expected,
                     "docker-pullable://"+IMAGE,"docker://"+expected,"containerd://"+expected)


def leaf(cg,uid,cid,declared):
    lines=cg.splitlines()
    need(len(lines)==2 and lines[0].startswith("0::/"),"cgroup_v2_record")
    need(re.fullmatch(r"[1-9][0-9]{0,19}",lines[1]) and 0<int(lines[1])<2**64,"leaf_inode")
    path=lines[0][3:]
    valid=[]
    for qos in ("","burstable","besteffort"):
        name="kubepods"+("-"+qos if qos else "")
        parent=name+"-pod"+uid.replace("-","_")+".slice"
        system="/kubepods.slice/"+(name+".slice/" if qos else "")+parent+"/cri-containerd-"+cid+".scope"
        fs="/kubepods/"+(qos+"/" if qos else "")+"pod"+uid+"/"+cid
        if path==system:
            valid.extend([system,parent+":cri-containerd:"+cid])
        if path==fs:
            valid.extend([fs,fs[1:]])
    need(valid,"host_leaf_uid_or_container")
    if declared is not None:
        need(declared in valid,"cri_leaf_mismatch")


def verify(folder):
    folder=Path(folder)
    def read(name):
        p=folder/name
        need(p.is_file() and not p.is_symlink() and 0<p.stat().st_size<=16*1024*1024,"missing_or_invalid_"+name)
        return p.read_bytes().decode("utf-8-sig")
    pod=parse(read("pod.json"))
    cri=parse(read("cri.json"))
    checkpoint=parse(read("checkpoint"))
    gpu=read("gpu.uuid").splitlines()
    need(len(gpu)==1 and re.fullmatch("GPU-"+UUID,gpu[0]),"single_gpu_uuid")
    gpu=gpu[0]
    meta,spec,status=pod["metadata"],pod["spec"],pod["status"]
    uid=meta["uid"]
    need(pod["kind"]=="Pod" and pod["apiVersion"]=="v1" and re.fullmatch(UUID,uid)
         and meta["name"] and meta["namespace"] and spec["nodeName"]
         and not meta.get("deletionTimestamp"),"pod_identity")
    need(spec["runtimeClassName"]=="nvidia" and len(spec["containers"])==1
         and not any(spec.get(x) for x in ("initContainers","ephemeralContainers","resourceClaims")),
         "runtime_or_container_count")
    container=spec["containers"][0]
    need(container["name"]=="cuda" and container["image"]==IMAGE,"container_image")
    resources=container["resources"]
    need(resources["limits"][RESOURCE]=="1" and resources.get("requests",{}).get(RESOURCE,"1")=="1",
         "gpu_quantity")
    need(status["phase"]=="Running" and len(status["containerStatuses"])==1,"pod_not_running")
    st=status["containerStatuses"][0]
    need(st["name"]=="cuda" and exact_number(st["restartCount"],0) and set(st["state"])=={"running"}
         and isinstance(st["state"]["running"],dict) and image_id(st["imageID"]),"api_status_or_image")
    raw=st["containerID"]
    need(re.fullmatch(r"containerd://[a-f0-9]{64}",raw),"container_id")
    cid=raw.split("://")[1]
    cs,ci=cri["status"],cri["info"]
    if isinstance(ci,str):
        ci=parse(ci)
    need(cs["id"]==cid and cs["metadata"]["name"]=="cuda" and exact_number(cs["metadata"].get("attempt",0),0)
         and cs["state"]=="CONTAINER_RUNNING" and type(ci["pid"]) is int and ci["pid"]>1,"cri_status_or_pid")
    need(image_id(cs["imageRef"]),"cri_image")
    for k,value in {"pod.uid":uid,"pod.namespace":meta["namespace"],"pod.name":meta["name"],"container.name":"cuda"}.items():
        need(cs["labels"]["io.kubernetes."+k]==value,"cri_kubernetes_identity")
    runtime=ci.get("runtimeSpec",{})
    if isinstance(runtime,str):
        runtime=parse(runtime)
    annotations=runtime.get("annotations",{})
    for k,value in {"sandbox-uid":uid,"sandbox-name":meta["name"],"sandbox-namespace":meta["namespace"],
                    "container-name":"cuda","container-type":"container"}.items():
        key="io.kubernetes.cri."+k
        if key in annotations:
            need(annotations[key]==value,"oci_identity")
    declared=runtime.get("linux",{}).get("cgroupsPath")
    leaf(read("cgroup"),uid,cid,declared)
    entries=[e for e in checkpoint["Data"]["PodDeviceEntries"] if e["ResourceName"]==RESOURCE]
    need(len(entries)==1 and entries[0]["PodUID"]==uid and entries[0]["ContainerName"]=="cuda","allocation_identity")
    alloc=entries[0]["DeviceIDs"]
    need(isinstance(alloc,dict) and alloc and all(isinstance(v,list) and v for v in alloc.values())
         and {d for ids in alloc.values() for d in ids}=={gpu},"allocation_device")
    log=read("pod.log").splitlines()
    need(log and log[0].startswith("{") and not any(s.strip().startswith("{") for s in log[1:]),"ambiguous_log")
    result=parse(log[0])
    need(result["gpu"]=="NVIDIA H100 NVL" and exact_number(result["count"],1)
         and type(result["driver_api"]) is int and result["driver_api"]>0,"cuda_device")
    need(result["uuid_sha256"]==digest(gpu.encode("ascii")),"cuda_process_uuid")
    expected=b"".join((i*i+7).to_bytes(4,"little") for i in range(256))
    need(result["kernel_sha256"]==PTX and result["output_sha256"]==digest(expected),"calculation_hash")
    need(result["synchronized"] is True and exact_number(result["matched"],256)
         and exact_number(result["expected"],256),"arithmetic_or_sync")
    return dict(BASE,consistent=True,api_cri_identity=True,host_leaf_matches=True,cri_leaf_compared=declared is not None,
                inode_observed=True,checkpoint_uuid_matches_host_and_cuda=True,driver_api=result["driver_api"],
                gpu_count=1,synchronized=True,matched=256,expected=256,kernel_and_output_hashes_verified=True)


if __name__=="__main__":
    try:
        need(len(sys.argv)==2,"one_input_directory_required")
        outcome=verify(sys.argv[1])
    except Refusal as exc:
        outcome=dict(BASE,consistent=False,reason=str(exc))
    except Exception:
        outcome=dict(BASE,consistent=False,reason="unreadable_or_unrecognized_evidence")
    print(json.dumps(outcome,sort_keys=True))
    raise SystemExit(0 if outcome["consistent"] else 2)
