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
    else:tag=tag.split(":")[0]+":t-4757a41"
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

import copy,concurrent.futures as cf
keydir='/var/lib/runtimeguard/t-node-v1'
second=ds[:-1]+'b'
def update(resource,restore=False):
    flags,obj=parts(resource)
    live=json.loads(kub(f'{flags} get {obj} -ojson'))
    template=live['spec']['template']['spec']
    path=private/('original-'+obj.split('/')[-1]+'.json')
    original=json.loads((here.parents[2]/'qcpu/images.json').read_bytes())
    role='manager' if resource==op else 'agent'
    if not path.exists():
        assert not restore and template['containers'][0]['image']==original[role]
        write(path,template)
    old=json.loads(path.read_bytes())
    target=copy.deepcopy(old)
    if not restore:
        c=target['containers'][0]
        c['image']=images[role]
        next(e for e in c['env'] if e['name']=='AGENT_IMAGE_DIGEST')['value']=images['agent']
        if role=='agent':
            assert target['nodeSelector']['kubernetes.io/hostname']=='runtimeguard-worker-'+resource[-1]
            c['args']=['--poll-interval=1s','--evidence-interval=2s','--worker-trust-validation=true','--node-key-dir=/rg-identity']
            c['env']=[e for e in c['env'] if e['name']!='AGENT_SIGNING_KEY_HEX']
            c['volumeMounts'].append(dict(name='rg-identity',mountPath='/rg-identity'))
            target['volumes'].append(dict(name='rg-identity',hostPath=dict(path=keydir,type='Directory')))
    if template!=target:
        assert template==old if not restore else template['containers'][0]['image']==images[role]
        changes=[dict(op='test',path='/metadata/uid',value=live['metadata']['uid']),
                 dict(op='test',path='/spec/template/spec',value=template),
                 dict(op='replace',path='/spec/template/spec',value=target)]
        kub(f'{flags} patch {obj} --type=json --patch-file=/dev/stdin',json.dumps(changes).encode())
    kub(f'{flags} rollout status {obj} --timeout=90s')
    active=json.loads(kub(f'{flags} get {obj} -ojson'))['spec']['template']['spec']
    assert active==target,resource

def inspect():
    assert kub('get --raw=/readyz').strip()==b'ok'
    data={}
    for role,host,release in [('pilot',PILOT,1077),('control',CP,1074),('worker',worker,1064),('signer',WORKERS[1],1064)]:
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
    active=[p for p in pods if p['spec'].get('nodeName') in (CP,*WORKERS) and p['status']['phase']=='Running']
    for kind in ['calico-node','coredns']:
        assert any(p['metadata']['name'].startswith(kind+'-') for p in active),kind
    data['containers']={}
    for component,node,key in [('runtime-guard-agent-a-',worker,'agent'),('runtime-guard-agent-b-',WORKERS[1],'agent'),('runtime-guard-operator-controller-manager-',CP,'manager')]:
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
    from hygiene import identity,empty,idle
    assert all(idle(n) for n in WORKERS)
    assert kub('auth can-i patch runtimeplacementevidences --subresource=status -n aiops-system').strip()==b'yes'
    for host in WORKERS:ssh(host,f'sudo -n install -d -o root -g root -m 700 {keydir}')
    with cf.ThreadPoolExecutor(3) as pool:
        list(pool.map(image_transfer,[*WORKERS,CP],['agent','agent','manager']))
    update(op)
    with cf.ThreadPoolExecutor(2) as pool:list(pool.map(update,[ds,second]))
    time.sleep(4)
    active={}
    for host in WORKERS:
        raw=ssh(host,f"sudo -n stat -c '%u %a %s' {keydir}/seed && sudo -n cat {keydir}/public.hex").stdout.decode().splitlines()
        assert raw[0]=='0 600 32' and len(bytes.fromhex(raw[1]))==32
        active[host]=raw[1]
    assert len(set(active.values())|{(frozen/'retired.hex').read_text().strip(),get_keys('scheduler')['PUBLIC_KEY_HEX']})==4
    if not (here/'pins.json').exists():write(here/'pins.json',active)
    assert pins()==active
    upload()
    state=inspect()
    state.update(agent=identity(),signer=identity(WORKERS[1]),fingerprints={n:hashlib.sha256(bytes.fromhex(k)).hexdigest() for n,k in active.items()})
    assert empty(state['maps']) and idle()
    for who in ('agent','signer'):
        assert state[who]['restarts']==0 and state[who]['ready'] and state[who]['image']==images['agent']
    raw=(private/'witness').read_bytes()
    target=keydir+'/witness'
    h=ssh(WORKERS[1],f"sudo -n sh -c 'umask 077; cat > {target} && chmod 700 {target} && sha256sum {target}'",body=raw)
    assert h.stdout.decode().split()[0]==hashlib.sha256(raw).hexdigest()
    write(here/'enrolled.json',state)
    print('enrolled two authenticated node identities')
