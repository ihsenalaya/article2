"""Run the steps from a single Linux invocation, under an independent private lease.
No cloud client or credential is embedded here. The owner provides the adapter.
"""
import json
import os
from pathlib import Path
import subprocess
import sys
import time

ORDER=("opened","identify","cache","grant","withhold","switch","transformers","vllm")
COMMAND=dict(opened="check4",identify="device_batch",cache="manage",grant="device_batch",
             withhold="device_batch",switch="manage",transformers="admit6",vllm="admit6",
             restore="manage",closed="check4")

def need(ok,message):
    if not ok: raise RuntimeError(message)

def record(d,name,content):
    with (d/name).open("x",encoding="utf-8") as file:
        json.dump(content,file,sort_keys=True)
        file.flush()
        os.fsync(file.fileno())

def run_step(d,u,stage):
    need(stage in COMMAND,"unsupported action")
    prefix="step-"+stage
    record(d,prefix+".reserved",dict(stage=stage,utc=time.time()))
    with (d/(prefix+".log")).open('xb') as log,(d/(prefix+".err")).open("xb") as err:
        code=subprocess.call([sys.executable,"-B",str(u/(COMMAND[stage]+".py")),stage],
                             stdout=log,stderr=err,stdin=subprocess.DEVNULL)
    record(d,prefix+".rc",code)
    need(code==0,"failed "+stage)

def execute(d,adapter):
    """The adapter must not start a VM before calling start_and_confirm()."""
    d=Path(d)
    need(not any((d/f).exists() for f in ("off","lease.json","stop","inspect","switch-deadline"))
         and not list(d.glob("step-*")),"existing reservation")
    record(d,"single-entry",dict(pid=os.getpid(),utc=time.time()))
    adapter.preflight()
    opened=False
    switching=False
    try:
        adapter.start_and_confirm()
        try:
            for stage in ORDER:
                adapter.guard(stage)
                if stage=="switch":switching=True
                adapter.step(stage)
                if stage=="opened":opened=True
            adapter.results()
        finally:
            try:
                if switching:adapter.step("restore")
            finally:
                if opened:adapter.step("closed")
    finally:
        adapter.stop_and_verify()
    record(d,"sequence-complete",dict(utc=time.time()))

def refreshed_patch(before,live,patch):
    """A fresh object version may be used only for the identical workload."""
    b=before["metadata"]
    a=live["metadata"]
    need(all(a[k]==b[k] for k in ("name","namespace","uid","generation")) and
         all(live[k]==before[k] for k in ("kind","apiVersion","spec")) and
         not a.get("deletionTimestamp"),"object replaced, changed or retiring")
    need(live["kind"] in ("DaemonSet","Deployment") and
         patch[:2]==[dict(op="test",path="/metadata/uid",value=b["uid"]),
                     dict(op="test",path="/metadata/resourceVersion",value=b["resourceVersion"])],
         "missing object preconditions")
    return [patch[0],dict(patch[1],value=a["resourceVersion"]),*patch[2:]]
