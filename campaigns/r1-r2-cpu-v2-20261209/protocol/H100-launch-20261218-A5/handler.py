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
import startup as hook
import subprocess
def created(args,cid,record,pin):
    root=F/pin['uid']
    state=record["state"]
    ob=record["observed"]
    rt.require(state['id']==cid and hook.observe(state)==ob,'changed init process')
    prefix=args[:args.index('create' if 'create' in args else 'start')]
    raw=subprocess.check_output([rt.NVIDIA,*prefix,'state',cid],timeout=3)
    current=rt.parse(raw)
    rt.require(current['id']==cid and current['status']=='created' and current['pid']==ob['pid'] and
               Path(current['bundle']).resolve()==B/cid and hook.observe(state)==ob,'not held before start')
    return dict(status=current['status'],id=cid,pid=ob['pid'],utc=time.time(),boot=ob['boot'])
def barrier(args,cid,pin):
    root=F/pin['uid']
    record=rt.parse(rt.trusted_file(root/'entered'))
    state,ob=record['state'],record['observed']
    record['after_nvidia']=created(args,cid,record,pin)
    with (root/'checked').open('xb') as f:f.write(hook.wire(record))
    os.rename(root/'checked',root/'seen')
    end=time.monotonic()+34
    while time.monotonic()<end and time.time()<pin['deadline']:
        if (root/'armed').is_file():break
        time.sleep(.05)
    else: raise TimeoutError("no release authority")
    fresh=rt.parse(rt.trusted_file(H/'host.json'))
    rt.require(0<fresh['deadline']-time.time()<=15 and fresh['deadline']<=pin['deadline'] and
               dict(fresh,deadline=pin['deadline'])==pin,'wrong pin')
    rt.require(ob==hook.observe(state),'PID changed')
    hook.wait_for_release(fresh,lambda:hook.observe(state),hook.exchange)
    evidence=created(args,cid,record,fresh)
    with (root/'oci-released').open('xb') as f:f.write(hook.wire(dict(observed=ob,created=evidence,utc=time.time())))
def main(args):
    pins=rt.parse(rt.trusted_file(F/'pins'))
    rt.require(sha(Path(rt.NVIDIA))==pins['nvidia_sha256'],'NVIDIA binary')
    for f,h in pins['binaries'].items():rt.require(sha(H/f)==h,'handler drift')
    rt.require(not set(args)&{'run','restore','checkpoint','exec'},'unexpected lifecycle')
    if 'create' not in args and 'start' not in args:os.execv(rt.NVIDIA,[rt.NVIDIA,*args])
    rt.require(time.time()<pins['deadline'] and Path('/proc/sys/kernel/random/boot_id').read_text().strip()==pins['boot'],'expired runtime')
    cfg=Path('/var/lib/rancher/k3s/agent/etc/containerd')
    rt.require(sha(cfg/'config.toml')==pins['config'] and not list((cfg/'config-v3.toml.d').glob('*.toml')),'foreign imports')
    cid=args[-1]
    rt.require(rt.re.fullmatch('[a-f0-9]{64}',cid) is not None,'container id')
    where=B/cid
    rt.require('start' in args or Path.cwd().resolve()==where or str(where) in args,'bundle root')
    spec=rt.parse(rt.trusted_file(where/'config.json'))
    a=spec['annotations']
    if a.get('io.kubernetes.cri.sandbox-namespace')=='kube-system':
        plugin=pins['plugin']
        if 'start' in args:
            rt.require(a['io.kubernetes.cri.sandbox-uid']==plugin['uid'],'foreign plugin')
            os.execv(rt.NVIDIA,[rt.NVIDIA,*args])
        pg.approve_create(spec,plugin,time.time(),pins['boot'])
        rt.require(pg.bundle(args,str(B),str(Path.cwd()))==where/'config.json','plugin bundle')
        os.execv(rt.NVIDIA,[rt.NVIDIA,*args])
    pin=rt.parse(rt.trusted_file(H/'host.json'))
    rt.require(pin['namespace']=='rg-h0' and pin['action'] in ('H0-transformers','H0-vllm') and
              a['io.kubernetes.cri.sandbox-uid']==pin['uid'] and a['io.kubernetes.cri.sandbox-name']==pin['pod'] and
              time.time()<pin['deadline']<=pins['deadline'],'unbound workload')
    if a.get('io.kubernetes.cri.container-type')=='container':
        rt.require(spec['process']['args']==pin['args'] and a['io.kubernetes.cri.image-name'].endswith('@sha256:'+pin['image']),'process')
    app=a.get('io.kubernetes.cri.container-type')=='container'
    if 'start' in args:
        if app:
            folder=F/pin['uid']
            record=rt.parse(rt.trusted_file(folder/'seen'))
            released=rt.parse(rt.trusted_file(folder/'oci-released'))
            rt.require(record["observed"]==released["observed"] and time.time()<pin["deadline"],"start not authorized")
            proof=created(args,cid,record,pin)
            with (folder/'start-once').open('xb') as f:f.write(hook.wire(proof))
        else:rt.require(a['io.kubernetes.cri.container-type']=='sandbox','invalid OCI role')
        os.execv(rt.NVIDIA,[rt.NVIDIA,*args])
    rt.BUNDLES=B
    rt.HOOK=str(H/'entry_state.py')
    if not app:rt.execute(args)
    rt.require(sha(Path('/usr/bin/nvidia-ctk'))=='ac1800e8379cca4380ea75bc70fc407c4b6124b6672cd9feb492cbafd3c5d02c','toolkit changed')
    child=os.fork()
    if child==0:
        try:rt.execute(args)
        finally:os._exit(75)
    _,status=os.waitpid(child,0)
    rt.require(os.waitstatus_to_exitcode(status)==0,'native create failed')
    barrier(args,cid,pin)
if __name__=='__main__':
    try:main(sys.argv[1:])
    except Exception:
        with (F/'runtime-errors').open('a') as f:traceback.print_exc(file=f)
        sys.exit(75)
