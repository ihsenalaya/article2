"""Host-only inventory and binding for the single existing NVIDIA plugin."""
import os,subprocess,sys,json,hashlib,time,tomllib
from pathlib import Path
F=Path('/var/lib/runtimeguard-h0/act5')
H=Path('/opt/runtimeguard/h100')
K=Path('/var/lib/rancher/k3s/agent/etc/containerd')
N=Path('/usr/bin/nvidia-container-runtime')
sys.path.insert(0,str(F))
import prepare
def need(ok,msg):
    if not ok: raise ValueError(msg)
def get(*args):
    return json.loads(subprocess.check_output(['k3s','kubectl','--request-timeout=8s',*args,'-o','json']))
def sha(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def plugin():
    ds=get('-n','kube-system','get','ds','nvidia-device-plugin')
    uid=ds["metadata"]["uid"]
    node,=get('get','nodes')['items']
    need(node["status"]["allocatable"].get('nvidia.com/gpu')=='1',"GPU unavailable")
    pod,=[i for i in get('-n','kube-system','get','pods')['items'] if any(q['uid']==uid for q in i['metadata'].get('ownerReferences',[])) and not i['metadata'].get('deletionTimestamp')]
    st,=pod['status']['containerStatuses']
    need(st['ready'] and type(st['restartCount']) is int,"plugin readiness")
    boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    # R7 binding checks are reused with the original plugin class for a single handler.
    # Check the class on both observed resources before calling the shared validator.
    original=prepare.resources
    def expected():
        cls,decl=original()
        decl['spec']['template']['spec']['runtimeClassName']='nvidia'
        return cls,decl
    prepare.resources=expected
    try:pin=prepare.bind(ds,pod,node['metadata']['name'],boot,sha(N),int(sys.argv[2]))
    finally:prepare.resources=original
    pin['container']=st['containerID'];pin['restarts']=st['restartCount']
    return pin
def main():
    conf=(K/'config.toml').read_bytes()
    need(not (K/'config-v3.toml.d').is_symlink() and not list((K/'config-v3.toml.d').glob('*.toml')),'foreign imports')
    src=(F/'k3s-toml').read_bytes()
    need(hashlib.sha256(src).hexdigest()==prepare.SOURCE and src.count(b'/usr/bin/nvidia-container-runtime')==1,'unknown native render')
    new=src.replace(b'/usr/bin/nvidia-container-runtime',b'/opt/runtimeguard/h100/handler.py')
    a=tomllib.loads(src.decode())
    b=tomllib.loads(new.decode())
    prepare.handlers(a)['nvidia']['options']['BinaryName']=str(H/'handler.py')
    need(a==b,'unrelated change')
    pl=plugin()
    need(get('get','runtimeclass','nvidia')['handler']=='nvidia','wrong runtime class')
    network=get('-n','rg-h0','get','networkpolicy','private-h0')['spec']
    need(network['podSelector']=={} and set(network['policyTypes'])=={'Ingress','Egress'} and not network.get('egress') and not network.get('ingress'),'network policy')
    pins=dict(boot=pl["boot"],deadline=pl['deadline'],plugin=pl,nvidia_sha256=sha(N),config=hashlib.sha256(new).hexdigest(),
              binaries={name:sha(H/name) for name in ['handler.py','runtime.py','startup.py','entry_state.py','plugin_gate.py','dispatch.py','observe-assignment','relay.py','live_bridge.py']})
    if sys.argv[1]=='prepare':
        need(src==conf and not (K/'config-v3.toml.tmpl').exists() and not (K/'config.toml.tmpl').exists(),'unexpected source')
        (F/'pending').write_bytes(new)
        (F/'pins').write_text(json.dumps(pins))
    elif sys.argv[1]=='active':
        need(conf==new and json.loads((F/'pins').read_bytes())==pins,'runtime or plugin drift')
        actual=tomllib.loads((F/'effective').read_text())
        observed=prepare.handlers(actual)
        need(observed.keys()==prepare.handlers(b).keys(),'runtime aliases')
        for k,r in prepare.handlers(b).items():
            live=observed[k]
            need(not live.get('runtime_path') and live['runtime_type']==r['runtime_type'] and live.get('options',{}).get('BinaryName','')==r.get('options',{}).get('BinaryName',''),'runtime drift')
            if k!='runhcs-wcow-process':need(live['options']['SystemdCgroup'],'wrong cgroups')
        need(actual['plugins'][prepare.RUNTIME]['cni']['conf_dir']==b['plugins'][prepare.RUNTIME]['cni']['conf_dir'],'CNI')
    else: raise ValueError('phase')
    print(json.dumps(pins))
if __name__=='__main__':main()
