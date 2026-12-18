#!/usr/bin/python3 -I
"""Custom BinaryName only for the S RuntimeClass on the enrolled workers."""
import json, os, re, sys, tempfile, time
from pathlib import Path
ROOT=Path('/opt/rg-s')
RUNC='/usr/sbin/runc'

def add_hook(spec):
    a=spec.get('annotations',{})
    kind=a.get('io.kubernetes.cri.container-type')
    if kind=='sandbox':return False
    if kind!='container':raise ValueError('unknown CRI type')
    name=a.get('io.kubernetes.cri.container-name')
    if name not in ('probe','launcher'):raise ValueError('unapproved workload')
    if not re.fullmatch('run-rgs-e9-[a-z0-9-]+',a.get('io.kubernetes.cri.sandbox-namespace','')):
        raise ValueError('unknown namespace')
    hooks=spec.setdefault('hooks',{}).setdefault('createRuntime',[])
    if hooks:raise ValueError('unexpected runtime hook')
    hook='/opt/rg-s/startup-hook'
    hooks.append(dict(path=hook,args=[hook],timeout=50))
    return True

def execute(args):
    if 'run' in args or 'restore' in args:raise ValueError('unsupported lifecycle')
    if 'create' in args:
        cid=args[-1]
        if not re.fullmatch('[a-f0-9]{64}',cid):raise ValueError('unknown container id')
        folder=Path('/run/containerd/io.containerd.runtime.v2.task/k8s.io')/cid
        for i,v in enumerate(args):
            if v in ['--bundle','-b'] and Path(args[i+1]).resolve()!=folder:raise ValueError('bundle mismatch')
            if v.startswith('--bundle=') and Path(v.split('=',1)[1]).resolve()!=folder:raise ValueError('bundle mismatch')
        f=folder/'config.json'
        if folder.resolve()!=folder or f.is_symlink() or f.stat().st_uid!=0:raise ValueError('untrusted bundle')
        data=json.loads(f.read_bytes())
        changed=add_hook(data)
        if changed:
            with tempfile.NamedTemporaryFile(dir=folder,delete=False) as t:
                t.write(json.dumps(data,separators=(',',':')).encode())
                t.flush()
                os.fsync(t.fileno())
            os.replace(t.name,f)
        record=dict(t=time.monotonic_ns(),id=cid,applied=changed)
        with (ROOT/'invocations.jsonl').open('a') as log:print(json.dumps(record),file=log)
    os.execv(RUNC,[RUNC,*args])

if __name__=='__main__':execute(sys.argv[1:])
