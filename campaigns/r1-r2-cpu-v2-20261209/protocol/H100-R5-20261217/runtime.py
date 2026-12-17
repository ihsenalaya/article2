#!/usr/bin/python3 -I
"""Candidate K3s BinaryName for an isolated H0 NVIDIA handler. Never installs itself."""
import hashlib,json,os,re,stat,sys,tempfile
from pathlib import Path

BASE=Path("/opt/runtimeguard/h100")
HOOK=str(BASE/"startup.py")
BUNDLES=Path("/run/containerd/io.containerd.runtime.v2.task/k8s.io")
NVIDIA="/usr/bin/nvidia-container-runtime"

def require(ok,why):
    if not ok: raise ValueError(why)
def parse(data):
    def unique(kv):
        require(len(kv)==len(dict(kv)),"duplicate key")
        return dict(kv)
    return json.loads(data,object_pairs_hook=unique)
def trusted_file(p):
    require(p.is_absolute() and p.resolve()==p and p.is_file(),"unexpected file")
    for x in [p,*p.parents]:
        s=x.stat()
        require(s.st_uid==0 and not s.st_mode & (stat.S_IWGRP|stat.S_IWOTH),"unprotected host path")
    return p.read_bytes()
def add_hook(spec,namespace):
    a=spec["annotations"]
    require(namespace and a["io.kubernetes.cri.sandbox-namespace"]==namespace,"wrong namespace")
    kind=a["io.kubernetes.cri.container-type"]
    if kind=="sandbox":return False
    require(kind=="container" and a["io.kubernetes.cri.container-name"]=="vllm","unexpected application")
    require(spec["process"].get("noNewPrivileges") is True,"privilege escalation")
    require(not any(spec.get("hooks",{}).values()),"unexpected pre-existing hooks")
    spec["hooks"]={"createRuntime":[dict(path=HOOK,args=[HOOK],timeout=45)]}
    return True
def execute(args):
    # The NVIDIA runtime remains responsible for injection and delegation to runc.
    pin=parse(trusted_file(BASE/"host.json"))
    require(hashlib.sha256(trusted_file(Path(NVIDIA))).hexdigest()==pin["nvidia_sha256"],"runtime drift")
    require(hashlib.sha256(trusted_file(Path(HOOK))).hexdigest()==pin["hook_sha256"],"hook drift")
    require(not set(args)&{"restore","run","exec","checkpoint"},"unsupported lifecycle")
    if "create" in args:
        cid=args[-1]
        require(re.fullmatch("[a-f0-9]{64}",cid),"container ID")
        folder=BUNDLES/cid
        opts=[]
        for i,k in enumerate(args):
            if k in ("-b","--bundle"):opts.append(args[i+1])
            elif k.startswith("--bundle="):opts.append(k.split("=",1)[1])
            elif k.startswith("-b") and not k.startswith("--"):raise ValueError("ambiguous bundle")
            require(not k.startswith("--config"),"config override")
        require(len(opts)<=1 and (Path(opts[0]) if opts else Path.cwd()).resolve()==folder,"bundle drift")
        f=folder/"config.json"
        spec=parse(trusted_file(f))
        if add_hook(spec,pin["namespace"]):
            with tempfile.NamedTemporaryFile(dir=folder,delete=False) as t:
                t.write(json.dumps(spec,separators=(",",":")).encode())
                t.flush()
                os.fsync(t.fileno())
            os.replace(t.name,f)
    os.execv(NVIDIA,[NVIDIA,*args])

if __name__=="__main__":execute(sys.argv[1:])
