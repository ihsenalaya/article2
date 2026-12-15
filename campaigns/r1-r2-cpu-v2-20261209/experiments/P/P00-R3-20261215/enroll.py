"""Install the digest-pinned P build on worker A only in the enrolled lab."""
import json,subprocess as sp,time,datetime
from orchestrate import *
from qualify import wait_for

ds='-n runtime-guard-agent-system daemonset/runtime-guard-agent-a'
op='-n runtime-guard-operator-system deployment/runtime-guard-operator-controller-manager'

def parts(resource):
    switches,obj=resource.rsplit(' ',1)
    return switches,obj

def image_transfer(host,component):
    tag='ghcr.io/ihsenalaya/runtimeguard-qcpu-'+component+':p-1f905c6'
    if component=="manager":tag+="-m2"
    ref=images[component]
    sha=ref.split('@')[1]
    assert sp.check_output(['docker','inspect','--format','{{.Id}}',tag],text=True).strip()==sha
    with sp.Popen(['docker','image','save',tag],stdout=sp.PIPE) as p:
        res=sp.run(['ssh','-F',str(LAB/'ssh_config'),host,
           'sudo -n ctr -n k8s.io images import --platform linux/amd64 --digests -'],
            stdin=p.stdout,capture_output=True,timeout=240)
        p.stdout.close()
        assert p.wait(timeout=20)==0 and res.returncode==0
    ctr='sudo -n ctr -n k8s.io images'
    refs={r.split()[0]:r.split()[2] for r in ssh(host,ctr+' ls').stdout.decode().splitlines()[1:] if r.strip()}
    assert refs[tag]==sha
    if ref not in refs:ssh(host,ctr+' tag '+tag+' '+ref)
    data=json.loads(ssh(host,'sudo -n crictl --runtime-endpoint unix:///run/containerd/containerd.sock images -o json').stdout)
    assert any(ref in (x.get('repoDigests') or []) for x in data['images'])
    if host==worker:assert any(images['busybox'] in (x.get('repoDigests') or []) for x in data['images'])

def rollout(resource):
    flags,obj=parts(resource)
    current=json.loads(kub(f'{flags} get {obj} -ojson'))
    containers=current['spec']['template']['spec']['containers']
    c=containers[0]
    if resource==ds:
        assert current['spec']['template']['spec']['nodeSelector']['kubernetes.io/hostname']==worker
        c['image']=images['agent']
        c['args']=['--poll-interval=1s','--evidence-interval=2s','--worker-trust-validation=true']
    else:
        old=json.loads((here.parents[2]/'qcpu/images.json').read_text())
        assert c['image'] in (old['manager'],images['manager'])
        c['image']=images['manager']
    env=next(e for e in c['env'] if e['name']=='AGENT_IMAGE_DIGEST')
    env['value']=images['agent']
    # Preserve all other container fields, including secret references.
    change=dict(spec=dict(template=dict(spec=dict(containers=[dict(name=c['name'],image=c['image'],
                            env=[env],**({'args':c['args']} if resource==ds else {}))]))))
    kub(f'{flags} patch {obj} --type=strategic --patch-file=/dev/stdin',json.dumps(change).encode())
    kub(f'{flags} rollout status {obj} --timeout=85s')

def inspect():
    assert kub('get --raw=/readyz').strip()==b'ok'
    data={}
    for role,host,release in [('pilot',PILOT,1077),('control',CP,1074),('worker',worker,1064)]:
        fields=ssh(host,'uname -r; hostname -s; timedatectl show -p NTPSynchronized --value; stat -fc %T /sys/fs/cgroup; cat /proc/sys/kernel/random/boot_id').stdout.decode().splitlines()
        assert fields[:4]==[f'6.8.0-{release}-azure',host,'yes','cgroup2fs'],(role,fields[:4])
        data[role]=dict(kernel=fields[0],ntp=fields[2],fs=fields[3],boot=fields[4])
        if host!=PILOT:
            node=json.loads(kub('get node '+host+' -ojson'))['status']
            assert next(c['status'] for c in node['conditions'] if c['type']=='Ready')=='True'
            runtime=node['nodeInfo']['containerRuntimeVersion']
            kube=node['nodeInfo']['kubeletVersion']
            assert runtime=='containerd://2.2.1' and kube=='v1.30.14'
            data[role].update(runtime=runtime,kubelet=kube)
    assert 'bpf' in ssh(worker,'sudo -n cat /sys/kernel/security/lsm').stdout.decode().strip().split(',')
    pods=json.loads(kub('get pods -A -ojson'))['items']
    active=[p for p in pods if p['spec'].get('nodeName') in (CP,worker) and p['status']['phase']=='Running']
    for kind in ['calico-node','coredns']:
        assert any(p['metadata']['name'].startswith(kind+'-') for p in active),kind
    data['containers']={}
    for component,node,key in [('runtime-guard-agent-a-',worker,'agent'),('runtime-guard-operator-controller-manager-',CP,'manager')]:
        found=[p['status']['containerStatuses'][0] for p in active if p['metadata']['name'].startswith(component) and p['spec']['nodeName']==node]
        assert len(found)==1 and found[0]['imageID']==images[key] and found[0]['ready'],key
        data['containers'][key]=found[0]['imageID']
    data['maps']=snapshot([])
    data['utc']=time.time_ns()
    return data

if __name__=='__main__':
    assert kub('get --raw=/readyz').strip()==b'ok'
    print('loading pinned image',flush=True)
    assert kub("-n aiops-system get configmap attestation-scheduler-public-key -o jsonpath='{.data.publicKeyHex}'").decode().strip()==get_keys("scheduler")["PUBLIC_KEY_HEX"]
    assert public==(here.parents[2]/'qcpu/cloud/records/run-02/runtimeguard-worker-a/public.hex').read_text().strip()
    import concurrent.futures as cf
    with cf.ThreadPoolExecutor(2) as pool:
        list(pool.map(image_transfer,[worker,CP],['agent','manager']))
    print('installing pilot tools',flush=True)
    upload()
    for resource in [op,ds]:
        print('rolling out',resource,flush=True)
        rollout(resource)
    time.sleep(4)
    from hygiene import identity,empty,idle
    state=inspect()
    state['agent']=identity()
    write(private/'enrolled.json',state)
    assert empty(state['maps']) and idle() and state['agent']['restarts']==0
    write(here/'enrolled.json',state)
    print('enrolled',flush=True)
