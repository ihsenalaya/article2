#!/usr/bin/python3 -I
"""Single K3s nvidia handler. Only the pinned, pre-existing plugin or a held model."""
import os,hashlib,time,sys,json,traceback
from pathlib import Path
H=Path('/opt/runtimeguard/h100')
F=Path('/var/lib/runtimeguard-h0/act5')
sys.path.insert(0,str(H))
import runtime as rt
import plugin_gate as pg
B=Path('/run/k3s/containerd/io.containerd.runtime.v2.task/k8s.io')
def sha(p):return hashlib.sha256(rt.trusted_file(p)).hexdigest()
def main(args):
    pins=rt.parse(rt.trusted_file(F/'pins'))
    rt.require(sha(Path(rt.NVIDIA))==pins['nvidia_sha256'],'NVIDIA binary')
    for f,h in pins['binaries'].items():rt.require(sha(H/f)==h,'handler drift')
    rt.require(not set(args)&{'run','restore','checkpoint','exec'},'unexpected lifecycle')
    if 'create' not in args:os.execv(rt.NVIDIA,[rt.NVIDIA,*args])
    rt.require(time.time()<pins['deadline'] and Path('/proc/sys/kernel/random/boot_id').read_text().strip()==pins['boot'],'expired runtime')
    cfg=Path('/var/lib/rancher/k3s/agent/etc/containerd')
    rt.require(sha(cfg/'config.toml')==pins['config'] and not list((cfg/'config-v3.toml.d').glob('*.toml')),'foreign imports')
    cid=args[-1]
    rt.require(rt.re.fullmatch('[a-f0-9]{64}',cid) is not None,'container id')
    where=B/cid
    rt.require(Path.cwd().resolve()==where or str(where) in args,'bundle root')
    spec=rt.parse(rt.trusted_file(where/'config.json'))
    a=spec['annotations']
    if a.get('io.kubernetes.cri.sandbox-namespace')=='kube-system':
        plugin=pins['plugin']
        pg.approve_create(spec,plugin,time.time(),pins['boot'])
        rt.require(pg.bundle(args,str(B),str(Path.cwd()))==where/'config.json','plugin bundle')
        os.execv(rt.NVIDIA,[rt.NVIDIA,*args])
    pin=rt.parse(rt.trusted_file(H/'host.json'))
    rt.require(pin['namespace']=='rg-h0' and pin['action'] in ('H0-transformers','H0-vllm') and
              a['io.kubernetes.cri.sandbox-uid']==pin['uid'] and a['io.kubernetes.cri.sandbox-name']==pin['pod'] and
              time.time()<pin['deadline']<=pins['deadline'],'unbound workload')
    if a.get('io.kubernetes.cri.container-type')=='container':
        rt.require(spec['process']['args']==pin['args'] and a['io.kubernetes.cri.image-name'].endswith('@sha256:'+pin['image']),'process')
    rt.BUNDLES=B
    rt.HOOK=str(H/'entry_state.py')
    rt.execute(args)
if __name__=='__main__':
    try:main(sys.argv[1:])
    except Exception:
        with (F/'runtime-errors').open('a') as f:traceback.print_exc(file=f)
        sys.exit(75)
