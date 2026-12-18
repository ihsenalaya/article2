#!/usr/bin/python3 -I
"""Record createRuntime before the trusted NVIDIA helpers. Emit only the kernel-bound lifecycle record to the host."""
import os,sys,time,json,hashlib
from pathlib import Path
BASE=Path("/opt/runtimeguard/h100")
sys.path.insert(0,str(BASE))
import startup as hook
import runtime
state=runtime.parse(sys.stdin.buffer.read(65537))
pin=runtime.parse(runtime.trusted_file(BASE/'host.json'))
end=time.monotonic()+34
root=Path('/var/lib/runtimeguard-h0/act5')/pin['uid']
cid=state["id"]
ob=hook.observe(state)
assert Path(state['bundle']).resolve()==Path('/run/k3s/containerd/io.containerd.runtime.v2.task/k8s.io')/cid
config=runtime.parse(runtime.trusted_file(Path(state["bundle"])/"config.json"))
assert config["annotations"]["io.kubernetes.cri.sandbox-uid"]==pin["uid"]
assert config["process"]["args"]==pin["args"]
assert config["process"]["noNewPrivileges"]
data=dict(state={k:state[k] for k in ('id','pid','status','bundle')},observed=ob)
with (root/'pending').open('xb') as f:
    f.write(hook.wire(data));f.flush();os.fsync(f.fileno())
os.rename(root/'pending',root/'entered')
