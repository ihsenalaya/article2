"""Collect every report up to the pinned API tip, including updates between polls."""
import base64
import hashlib
import json
from pathlib import Path
import re
import time
from reports import capture,guest_reader,strict,need,sha

def drainer(work,ssh,verifier,tip,epoch):
    raw=lambda name:strict((work/name).read_bytes())
    proof=raw("external")
    area=base64.b64decode(raw("bundle")["TPM"]["Public"],validate=True)
    need("000b"+sha(area)==proof["KeyName"] and area[-68:-66]==area[-34:-32]==b"\0\x20","certified TPM key mismatch")
    point=(b"\x04"+area[-66:-34]+area[-32:]).hex()
    ob=raw("observation")
    policy=raw("active")
    need(policy["spec"]["binding"]["podUID"]==ob["UID"] and policy["status"]["appliedCgroupIDs"]==[ob["Cgroup"]],"leaf mismatch")
    # h0-assignment and check-bundle must have been verified independently.
    view=capture(work/"archive",guest_reader(ssh),tip,uid=ob["UID"],leaf=int(ob["Cgroup"]),
                 epoch=epoch,binding=proof["Binding"],exe=verifier,policy=work/"active",point=point)
    need(view["agent"]==policy["spec"]["agentIntegrity"]["expectedImageDigest"],"agent drift")
    return view

def all_published(work,ssh,uid,tip):
    need(re.fullmatch("[a-f0-9-]{36}",uid),"uid")
    folder=work/"archive"/uid
    expected=[f"{i:020d}.{stage}.json" for i in range(1,tip+1) for stage in ("prepared","published")]
    actual=ssh("cd /var/lib/runtime-guard-agent/h100-reports/"+uid+"; printf '%s\\n' *.json").decode().splitlines()
    need(sorted(actual)==sorted(expected) and all((folder/n).is_file() for n in actual),"pending or uncollected report")
    return True

def baseline(ssh):
    # The dedicated cluster must have no other policy. Only read BPF state.
    names=("exec_rules","file_rules","net_rules","cgroup_configs")
    maps=strict(ssh("bpftool -j map show"))
    ids={}
    for key in names:
        ident,=[m["id"] for m in maps if m.get("name")==key]
        need(type(ident) is int and ident>0,"invalid map ID")
        ids[key]=ident
    boot=ssh("cat /proc/sys/kernel/random/boot_id").decode().strip()
    pods=strict(ssh("k3s kubectl -n aiops-system get pods -l app.kubernetes.io/name=h0-agent -o json"))
    pod,=pods["items"]
    live,=pod["status"]["containerStatuses"]
    need(live["ready"] and live["restartCount"]==0 and boot,"agent unhealthy")
    return dict(maps=ids,boot=boot,pod=pod["metadata"]["uid"],container=live["containerID"])

def read_tables(ssh,identity):
    need(baseline(ssh)==identity,"map, boot or agent changed")
    raw=ssh("for n in "+" ".join(map(str,identity["maps"].values()))+
            ";do bpftool -j map dump id \"$n\" |python3 -c 'import json,sys;print(json.dumps(json.load(sys.stdin)))';done")
    tables=dict(zip(identity["maps"],map(strict,raw.splitlines()),strict=True))
    need(all(type(v) is list for v in tables.values()),"table read failed")
    need(baseline(ssh)==identity,"map, boot or agent changed")
    return tables

def clean(ssh,work,identity,*,attempts=8):
    consecutive=0
    for i in range(attempts):
        tables=read_tables(ssh,identity)
        with (work/("removed-%02d.json"%i)).open("xb") as f:
            f.write(json.dumps(tables).encode())
        consecutive=consecutive+1 if not any(tables.values()) else 0
        if consecutive==2:
            return
        time.sleep(1)
    raise ValueError("configuration or rule remains, keep traces and stop")
