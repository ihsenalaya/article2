"""E5-only temporary configuration, scoped to this series. The agent image and flags are chosen per slot."""
import os,copy,json,shutil,subprocess as sp,sys,time,hashlib,concurrent.futures as cf
from pathlib import Path
from qualify import ssh,kub,remote,LAB,TOOLS,CP,PILOT,WORKERS,write,get_keys,wait_for
here=Path(__file__).resolve().parent
campaign=here.parents[2]
frozen=campaign/'protocol'/here.name
protocol=json.loads((frozen/'conditions.json').read_bytes())
private=Path(os.environ['R'])
worker=WORKERS[0]
base='/var/tmp/rgp-'+os.environ['P_SESSION']
ds='-n runtime-guard-agent-system daemonset/runtime-guard-agent-a'
op='-n runtime-guard-operator-system deployment/runtime-guard-operator-controller-manager'
images=json.loads((here/'images.json').read_bytes())
original=json.loads((campaign/'qcpu/images.json').read_bytes())
archived_image=original['agent']
oci=private/'oci'
ARMS=('revision','unfixed')    # revision: the agent with the priority of the violation over the incomplete verdict (B1); unfixed: the agent of the earlier series, without it
IMPORTED={'unfixed-agent':'unfixed','revision-agent':'revision'}
keydir='/var/lib/runtimeguard/t-node-v1'
PARKED={'rg-r/parked':'true'}
rc='rgstartup'
def send(host,src,path,root=False):
    mode='sudo -n ' if root else ''
    raw=Path(src).read_bytes()
    cmd=f'{mode}install -m 755 /dev/stdin {path} && {mode}sha256sum {path}'
    assert ssh(host,cmd,body=raw).stdout.decode().split()[0]==hashlib.sha256(raw).hexdigest()
def transfer(pair):
    host,component=pair
    ref=images[component]
    ctr='sudo -n ctr -n k8s.io images'
    def refs():
        return {r.split()[0]:r.split()[2] for r in ssh(host,ctr+' ls').stdout.decode().splitlines()[1:] if r.strip()}
    if component in IMPORTED:
        arm=IMPORTED[component]
        record=json.loads((frozen/'oci.json').read_bytes())[arm]
        assert ref=='localhost/runtimeguard-r-agent@'+record['digest']
        archive=oci/(arm+'.oci.tar')
        assert hashlib.sha256(archive.read_bytes()).hexdigest()==record['archive_sha256']
        if refs().get(ref)!=record['digest']:
            out=sp.run(['ssh','-F',str(LAB/'ssh_config'),host,ctr+' import --platform linux/amd64 --digests -'],input=archive.read_bytes(),capture_output=True,timeout=240)
            assert out.returncode==0,out.stderr[:200]
            assert refs()[record['tag']]==record['digest']
            if ref not in refs():ssh(host,ctr+' tag '+record['tag']+' '+ref)
    else:
        tag=next(x.split()[2] for x in (campaign/'protocol/S00-R1-20261216/checks/local-images.txt').read_text().splitlines() if x.split()[1]==component)
        sha=ref.split('@')[1]
        assert sp.check_output(['docker','inspect','--format','{{.Id}}',tag],text=True).strip()==sha
        if refs().get(ref)!=sha:
            with sp.Popen(['docker','image','save',tag],stdout=sp.PIPE) as p:
                out=sp.run(['ssh','-F',str(LAB/'ssh_config'),host,ctr+' import --platform linux/amd64 --digests -'],
                    stdin=p.stdout,capture_output=True,timeout=240)
                p.stdout.close()
                assert p.wait(timeout=20)==0 and out.returncode==0
            assert refs()[tag]==sha
            if ref not in refs():ssh(host,ctr+' tag '+tag+' '+ref)
    data=json.loads(ssh(host,'sudo -n crictl --runtime-endpoint unix:///run/containerd/containerd.sock images -o json').stdout)
    assert any(ref in (x.get('repoDigests') or []) for x in data['images']),ref
def snapshot(ids=()):
    assert all(str(i).isdigit() for i in ids)
    return json.loads(ssh(worker,'sudo -n python3 -B '+base+'/worker.py maps '+' '.join(map(str,ids))).stdout)
from policy_s import clean_snapshot,continuity
def bpf():
    return json.loads(ssh(worker,'sudo -n python3 -B '+base+'/worker.py bpf').stdout)
RG_HOOKS={'lsm_exec','lsm_file_open','lsm_connect'}
def rg_loaded(b):
    return RG_HOOKS<={x['name'] for x in b['named'] if x['type']=='lsm'}
def clean():
    """State of the worker that does not assume any tool: the boot id and the inventory of the loaded BPF programs. The RuntimeGuard maps are checked (`rg_clean`) only when its agent runs."""
    b=bpf()
    assert b['rc']==0
    return dict(boot=b['boot'],bpf=b)
def rg_clean():
    s=snapshot()
    clean_snapshot(s)
    return s
def identity():
    items=json.loads(kub('-n runtime-guard-agent-system get pods --field-selector spec.nodeName='+worker+' -ojson'))['items']
    pod,=[p for p in items if p['metadata']['name'].startswith('runtime-guard-agent-a-')]
    c=pod['status']['containerStatuses'][0]
    return dict(uid=pod['metadata']['uid'],image=c['imageID'],container=c['containerID'],ready=c['ready'],restarts=c['restartCount'])
def update(resource,arm,mode=None):
    flags,obj=resource.rsplit(' ',1)
    live=json.loads(kub(f'{flags} get {obj} -ojson'))
    template=live['spec']['template']['spec']
    path=private/('original-'+obj.split('/')[-1]+'.json')
    role='manager' if resource==op else 'agent'
    if not path.exists():
        assert arm and template['containers'][0]['image']==original[role]
        write(path,template)
    old=json.loads(path.read_bytes())
    target=copy.deepcopy(old)
    if arm:
        c=target['containers'][0]
        c['image']=images[arm+'-'+role]
        next(e for e in c['env'] if e['name']=='AGENT_IMAGE_DIGEST')['value']=images[arm+'-agent']
        if role=='agent':
            assert target['nodeSelector']['kubernetes.io/hostname']==worker
            c['args']=list(protocol['conditions'][arm][mode])
            if arm in ARMS:
                c['args'].append('--node-key-dir=/rg-identity')
                c['env']=[e for e in c['env'] if e['name']!='AGENT_SIGNING_KEY_HEX']
                c['env'].append(dict(name='RG_S_GATE',value='required'))
                for name,mount,host in [('identity','/rg-identity',keydir),('gate','/run/rg-s','/run/rg-s')]:
                    c['volumeMounts'].append(dict(name='rg-'+name,mountPath=mount))
                    target['volumes'].append(dict(name='rg-'+name,hostPath=dict(path=host,type='Directory')))
    maintenance=None
    if template!=target:
        assert template==old or template['containers'][0]['image'] in [images[v+'-'+role] for v in ARMS]+([archived_image] if role=='agent' else [])
        if role=='agent' and arm=='revision' and any(e['name']=='RG_S_GATE' for e in template['containers'][0].get('env',[])):
            # A revision agent leaves its gate socket behind when it exits and the next one cannot bind it. The running agent is
            # stopped first (the Pod is parked on no node), the socket is removed only once nothing listens, then the target starts.
            maintenance=stop_agent(flags,obj,live)
            live=json.loads(kub(f'{flags} get {obj} -ojson'))
            template=live['spec']['template']['spec']
        changes=[dict(op='test',path='/metadata/uid',value=live['metadata']['uid']),dict(op='test',path='/spec/template/spec',value=template),dict(op='replace',path='/spec/template/spec',value=target)]
        kub(f'{flags} patch {obj} --type=json --patch-file=/dev/stdin',json.dumps(changes).encode())
    kub(f'{flags} rollout status {obj} --timeout=90s')
    active=json.loads(kub(f'{flags} get {obj} -ojson'))['spec']['template']['spec']
    assert target==active
    return maintenance
def stop_agent(flags,obj,live):
    template=live['spec']['template']['spec']
    if template.get('nodeSelector')!=PARKED:
        parked=copy.deepcopy(template);parked['nodeSelector']=dict(PARKED)
        changes=[dict(op='test',path='/metadata/uid',value=live['metadata']['uid']),dict(op='test',path='/spec/template/spec',value=template),dict(op='replace',path='/spec/template/spec',value=parked)]
        kub(f'{flags} patch {obj} --type=json --patch-file=/dev/stdin',json.dumps(changes).encode())
    def gone():
        items=json.loads(kub('-n runtime-guard-agent-system get pods --field-selector spec.nodeName='+worker+' -ojson'))['items']
        return not any(p['metadata']['name'].startswith('runtime-guard-agent-a-') for p in items)
    wait_for(gone,90,'agent Pod still present')
    out=json.loads(ssh(worker,'sudo -n python3 -B -',body=(here/'socket_check.py').read_bytes()).stdout)
    assert out['result'] in ('absent','unbound'),out
    return out
def parked():
    flags,obj=ds.rsplit(' ',1)
    return json.loads(kub(f'{flags} get {obj} -ojson'))['spec']['template']['spec'].get('nodeSelector')==PARKED
def select(arm,mode):
    """RuntimeGuard agent and manager on the image and flags of `mode` (also from the parked state)."""
    assert arm in ARMS
    assert not kub('get runtimesecuritypolicies -A -o name').strip()
    was_parked=parked()
    if not was_parked:rg_clean()
    current=None if was_parked else identity()
    maintenance=None
    if was_parked or current['image']!=images[arm+'-agent']:
        assert not kub('get namespace -o name |grep ^namespace/run-rgs- || true').strip()
        maintenance=json.loads(ssh(worker,'sudo -n python3 -B -',body=(here/'socket_check.py').read_bytes()).stdout)
    restarts=[]
    with cf.ThreadPoolExecutor(2) as pool:
        for found in pool.map(lambda resource:update(resource,arm,mode),[ds,op]):
            if found:restarts.append(found)
    # A ready Pod may still be waiting for the old manager lease.
    def elected():
        resources=json.loads(kub('-n runtime-guard-operator-system get pods -ojson'))['items']
        leader=kub("-n runtime-guard-operator-system get lease a63b8c7f.imperium.io -o jsonpath='{.spec.holderIdentity}'").decode().split('_')[0]
        if not any(x['metadata']['name']==leader and not x['metadata'].get('deletionTimestamp') and x['status']['containerStatuses'][0]['ready'] and x['status']['containerStatuses'][0]['imageID']==images[arm+'-manager'] for x in resources):return False
        return b'Starting workers' in kub('-n runtime-guard-operator-system logs '+leader+' --tail=-1')
    wait_for(elected,55,'controller not elected')
    pin=json.loads((here/'keys.json').read_text())[arm]
    remote('printf "%s\n" '+pin+' > '+base+'/public.hex && chmod 644 '+base+'/public.hex')
    ssh(PILOT,'cat > '+base+'/pins.json && chmod 644 '+base+'/pins.json',body=json.dumps({worker:pin}).encode())
    info=identity()
    assert info['ready'] and info['image']==images[arm+'-agent'] and info['restarts']==0
    for found in ([maintenance] if maintenance else [])+restarts:
        with (here/'socket-maintenance.jsonl').open('a') as f:
            print(json.dumps(dict(**found,uid=info['uid'],utc=time.time_ns())),file=f)
    return info
def park(step=None):
    """The RuntimeGuard agent is stopped (its Pod parked on no node) and its gate socket is verified unbound; the manager stays on the control plane."""
    flags,obj=ds.rsplit(' ',1)
    live=json.loads(kub(f'{flags} get {obj} -ojson'))
    if live['spec']['template']['spec'].get('nodeSelector')==PARKED:return None
    assert not kub('get runtimesecuritypolicies -A -o name').strip()
    return stop_agent(flags,obj,live)
CRDS=('tracingpolicies.cilium.io','tracingpoliciesnamespaced.cilium.io')
ONLINE_FULL='0-7'            # the worker has 8 vCPU (Standard_D8s_v7)
ONLINE_B1='0-1'              # B1 runs on 2 vCPU. Hyper-V refuses to take the CPUs offline on this guest (write to cpuN/online: I/O error), so all of user space is confined to CPUs 0-1 with the cpuset
                             # controller of the top-level slices of the unified cgroup hierarchy (reversible, written back at the end). CPUs 0 and 1 are the two hardware threads of one core.
SLICES=('init.scope','system.slice','user.slice','kubepods.slice')
def tool_pods_on_worker():
    items=json.loads(kub('get pods -A --field-selector spec.nodeName='+worker+' -ojson'))['items']
    return sorted([p['metadata']['namespace'],p['metadata']['name'],p['status'].get('phase'),all(c.get('ready') for c in p['status'].get('containerStatuses',[])),sum(c.get('restartCount',0) for c in p['status'].get('containerStatuses',[]))] for p in items
                  if p['metadata']['namespace'] in ('runtime-guard-agent-system','kubearmor') or p['metadata']['name'].startswith('runtimeguard-r1r2-tetragon-'))
def node_cpu():
    """CPU capacity and allocatable of the worker node as the API reports them (the kubelet reads the machine only at start: it keeps reporting 8 CPUs)."""
    st=json.loads(kub('get node '+worker+' -ojson'))['status']
    return dict(capacity=st['capacity']['cpu'],allocatable=st['allocatable']['cpu'])
def cpu_state():
    """The CPUs of the worker: hardware online mask, CPUs allowed to the commands of a login session (nproc), effective cpuset of the top-level slices, user-space tasks that are not confined, SMT siblings of CPU 0."""
    cmd=("cat /sys/devices/system/cpu/online; nproc; cat /sys/devices/system/cpu/cpu0/topology/thread_siblings_list; "
         "for s in "+' '.join(SLICES)+"; do echo $s $(cat /sys/fs/cgroup/$s/cpuset.cpus.effective); done; "
         "for p in /proc/[0-9]*; do pid=${p#/proc/}; [ \"$pid\" = 2 ] && continue; pp=$(awk '/^PPid:/{print $2}' $p/status 2>/dev/null); [ \"$pp\" = 2 ] && continue; "
         "echo task $pid $(awk '/^Cpus_allowed_list:/{print $2}' $p/status 2>/dev/null); done")
    out=ssh(worker,cmd).stdout.decode().splitlines()
    slices={l.split()[0]:l.split()[1] for l in out[3:3+len(SLICES)]}
    tasks=[l.split() for l in out[3+len(SLICES):] if l.startswith('task ')]
    return dict(online=out[0],nproc=int(out[1]),siblings=out[2],slices=slices,tasks=len(tasks),unconfined=sorted(set(t[2] for t in tasks if len(t)>2))) 
def confine_cpus():
    """All user space of the worker on CPUs 0-1 (cpuset of the top-level slices). The prior state is kept privately for the restoration proof."""
    before=cpu_state()
    assert before['online']==ONLINE_FULL and before['nproc']==8 and set(before['slices'].values())=={ONLINE_FULL},before
    before['node']=node_cpu()
    write(private/'cpus-before.json',dict(**before,utc=time.time_ns()))
    ssh(worker,"sudo -n sh -c 'for s in %s; do echo %s > /sys/fs/cgroup/$s/cpuset.cpus; done'"%(' '.join(SLICES),ONLINE_B1))
    after=cpu_state()
    assert after['nproc']==2 and set(after['slices'].values())=={ONLINE_B1},after
    return after
def restore_cpus():
    """The top-level slices may use every CPU again: the kernel refuses to write an empty list back (I/O error), so `cpuset.cpus` is set to the full range, which gives the same effective masks as before the series."""
    p=private/'cpus-before.json'
    if not p.exists():return None
    before=json.loads(p.read_text())
    ssh(worker,"sudo -n sh -c 'for s in %s; do echo %s > /sys/fs/cgroup/$s/cpuset.cpus; done'"%(' '.join(SLICES),ONLINE_FULL))
    now=cpu_state()
    assert now['online']==before['online'] and now['nproc']==before['nproc'] and now['slices']==before['slices'],(before,now)
    return dict(before=dict(online=before['online'],nproc=before['nproc'],slices=before['slices']),after=dict(online=now['online'],nproc=now['nproc'],slices=now['slices']))
def ring_info():
    """The ring buffer and the counters of the agent as the kernel reports them (type, size in bytes of the ring buffer)."""
    maps=json.loads(ssh(worker,'sudo -n /usr/sbin/bpftool -j map show').stdout)
    ev=[m for m in maps if m.get('name')=='events'];cnt=[m for m in maps if m.get('name')=='event_counters']
    assert len(ev)==1 and len(cnt)==1,'events / event_counters maps'
    return dict(events=dict(type=ev[0].get('type'),max_entries=ev[0].get('max_entries'),id=ev[0].get('id')),
                event_counters=dict(type=cnt[0].get('type'),max_entries=cnt[0].get('max_entries'),id=cnt[0].get('id')))
def bench(arm='revision'):
    """State of the bench, recorded with every slot: 2 online CPUs, the agent of the series (image, no restart), its ring buffer, the RuntimeGuard programs and no other tool."""
    cpus=cpu_state()
    assert cpus['nproc']==2 and set(cpus['slices'].values())=={ONLINE_B1},cpus
    cpus['node']=node_cpu()
    info=identity()
    assert info['ready'] and info['image']==images[arm+'-agent'] and info['restarts']==0
    b=bpf();assert b['rc']==0 and rg_loaded(b),'RuntimeGuard programs'
    pods=tool_pods_on_worker()
    assert all(p[0]=='runtime-guard-agent-system' for p in pods),pods
    return dict(cpus=cpus,agent=info,ring=ring_info(),programs=b['count'],types=b['types'],pods=pods,utc=time.time_ns())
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
    active=[p for p in pods if p['spec'].get('nodeName') in (CP,*WORKERS) and p['status']['phase']=='Running']
    for kind in ['calico-node','coredns']:
        assert any(p['metadata']['name'].startswith(kind+'-') for p in active),kind
    data['containers']={}
    for component,node,key in [('runtime-guard-agent-a-',worker,'agent'),('runtime-guard-operator-controller-manager-',CP,'manager')]:
        found=[p['status']['containerStatuses'][0] for p in active if p['metadata']['name'].startswith(component) and p['spec']['nodeName']==node]
        assert len(found)==1 and found[0]['imageID']==images[('revision-' if key=='manager' else 'revision-')+key] and found[0]['ready'],key
        data['containers'][key]=found[0]['imageID']
    data['maps']=snapshot([])
    data['utc']=time.time_ns()
    return data
def stage():
    assert kub('get --raw=/readyz').strip()==b'ok'
    assert kub("-n aiops-system get configmap attestation-scheduler-public-key -o jsonpath='{.data.publicKeyHex}'").decode().strip()==get_keys("scheduler")["PUBLIC_KEY_HEX"]
    assert not kub('get runtimeclass rgstartup --ignore-not-found -o name').strip()
    assert not kub('get runtimesecuritypolicies -A -o name').strip()
    assert not kub('get namespace -o name | grep ^namespace/run-rgs- || true').strip()
    pods=json.loads(kub('get pods -A --field-selector spec.nodeName='+worker+' -ojson'))['items']
    assert all(p['metadata']['namespace'] in ['kube-system','runtime-guard-agent-system','calico-system','tigera-operator'] for p in pods), sorted(set(p['metadata']['namespace'] for p in pods))
    print('checking isolated node')
    ssh(worker,'test ! -e /opt/rg-s && test ! -e /run/rg-s && sudo -n install -d -o root -g root -m 700 /opt/rg-s /run/rg-s')
    (private/'host-owned').touch()
    for src,name in [(here/'host.py','host.py'),(here/'runtime.py','runtime'),(TOOLS/'revision-hook','startup-hook')]:
        send(worker,src,'/opt/rg-s/'+name,True)
    revision=ssh(worker,'sudo -n cat '+keydir+'/public.hex').stdout.decode().strip()
    assert revision==json.loads((campaign/'experiments/T/T00-R1-20261216/pins.json').read_text())[worker]
    write(here/'keys.json',dict(revision=revision,unfixed=revision))
    print('loading pinned images')
    with cf.ThreadPoolExecutor(3) as pool:
        list(pool.map(transfer,[(worker,'revision-agent'),(worker,'unfixed-agent'),(CP,'revision-manager')]))
    data=json.loads(ssh(worker,'sudo -n crictl --runtime-endpoint unix:///run/containerd/containerd.sock images -o json').stdout)
    load_app_images()
    assert not kub('get namespace kubearmor --ignore-not-found -o name').strip(),'kubearmor namespace present'
    assert not any(kub('get crd '+c+' --ignore-not-found -o name').strip() for c in CRDS+('kubearmorpolicies.security.kubearmor.com',)),'tool CRDs already present'
    print('staging additional runtime')
    cfg=json.loads(ssh(worker,'sudo -n python3 -B /opt/rg-s/host.py install').stdout)
    write(here/'runtime.json',cfg)
    kub('create -f -',json.dumps(dict(apiVersion='node.k8s.io/v1',kind='RuntimeClass',metadata=dict(name=rc,labels={'rg-s':here.name.lower()}),handler=rc,scheduling=dict(nodeSelector={'kubernetes.io/hostname':worker}))).encode())
    (private/'rc-owned').touch()
    for h in [worker,PILOT]:ssh(h,'mkdir -m 755 '+base)
    upload()
    print('confining user space to CPUs 0-1 (2 vCPU bench)')
    confine_cpus()
    time.sleep(10)                  # the processes settle on two CPUs; the agent starts after, so that it sees two CPUs
    print('starting revision agent')
    select('revision','b1')
    result=inspect()
    result['bench']=bench()
    write(here/'enrolled.json',result)
    print('revision verified')
def build_c(source,dest):
    """Static C binaries, reproducible: one source file, fixed flags, no interpreter."""
    sp.run(['gcc','-static','-O2','-s','-fno-ident','-Wall','-Werror','-pthread','-o',str(dest),str(source)],check=True)
    assert 'INTERP' not in sp.check_output(['readelf','-l',str(dest)],text=True)
    return hashlib.sha256(Path(dest).read_bytes()).hexdigest()
def tools_static():
    """The static generator of B1 (one source file, no interpreter). A rebuild must reproduce the frozen digest exactly (images.json `rategen_sha256`)."""
    dest=private/'rategen'
    if not dest.exists():build_c(here/'rategen.c',dest)
    digest=hashlib.sha256(dest.read_bytes()).hexdigest()
    assert digest==images['rategen_sha256'],'rategen differs from the frozen build'
    return dict(rategen=dest)
STATIC=('rategen',)
def load_app_images():
    """The pinned application images of the series, from the local Docker store to containerd of the worker (same method as the other series). Every digest reference must be listed afterwards."""
    local=json.loads((here/'local-images.json').read_bytes())
    ctr='sudo -n ctr -n k8s.io images'
    def refs():
        return {r.split()[0]:r.split()[2] for r in ssh(worker,ctr+' ls').stdout.decode().splitlines()[1:] if r.strip()}
    for comp in COMPS:
        ref=images[comp];rec=local[comp];sha=rec['local_id']
        assert sp.check_output(['docker','inspect','--format','{{.Id}}',rec['image']],text=True).strip()==sha,comp+' differs from the frozen local image'
        assert ref.split('@')[1]==sha,comp+' reference'
        if refs().get(ref)==sha:continue
        tag='rg-e5/%s:pinned'%comp
        sp.run(['docker','tag',rec['image'],tag],check=True)
        with sp.Popen(['docker','image','save',tag],stdout=sp.PIPE) as p:
            out=sp.run(['ssh','-F',str(LAB/'ssh_config'),worker,ctr+' import --platform linux/amd64 --digests -'],stdin=p.stdout,capture_output=True,timeout=900)
            p.stdout.close()
            assert p.wait(timeout=60)==0 and out.returncode==0,out.stderr[:200]
        assert refs()['docker.io/'+tag]==sha,comp+' digest after import'
        ssh(worker,ctr+' tag --force docker.io/'+tag+' '+ref)
    data=json.loads(ssh(worker,'sudo -n crictl --runtime-endpoint unix:///run/containerd/containerd.sock images -o json').stdout)
    listed={r for x in data['images'] for r in (x.get('repoDigests') or [])}
    for comp in COMPS:
        assert images[comp] in listed,comp+' image missing on the worker'
COMPS=('redis',)
def upload():
    import tempfile,e6model
    built=tools_static()
    for src,name in [(here/'worker.py','worker.py'),(here/'rcfg.py','rcfg.py')]:
        send(worker,src,base+'/'+name)
    ssh(worker,'mkdir -p -m 755 %s/b1'%base)
    send(worker,built['rategen'],base+'/b1/rategen')
    ssh(worker,'chmod 755 %s/b1/rategen'%base)
    # Gate directory of the wrapper device (attribution): the Pod (user 65532) creates the gate file with `touch`, or the host creates it (worker.py gate)
    ssh(worker,'mkdir -p %s/g && chmod 777 %s/g'%(base,base))
    # Fixture tree of the host: the fake credential file and the fake protected file (c), read-only in the Pod
    with tempfile.TemporaryDirectory() as work:
        w=Path(work);(w/'c').mkdir()
        (w/'c'/'credentials').write_bytes(e6model.CRED_BYTES)
        (w/'c'/'protected').write_bytes(e6model.PROT_BYTES)
        ssh(worker,'mkdir -p -m 755 %s/c'%base)
        for f in sorted((w/'c').iterdir()):send(worker,f,base+'/c/'+f.name)
        ssh(worker,'chmod 644 %s/c/credentials %s/c/protected'%(base,base))
    for src,name in [(here/'namespace_ready.py','namespace_ready.py'),(here/'pilot.py','pilot.py'),(here/'isolated.py','isolated.py'),(here/'images.json','images.json'),
                     (here/'e5model.py','e5model.py'),(here/'e5apps.py','e5apps.py'),(here/'b1model.py','b1model.py'),(here/'profiles.json','profiles.json'),(here/'rcfg.py','rcfg.py'),
                     (campaign/'scripts/appraise_evidence.py','appraise_evidence.py'),(TOOLS/'revision-verify-evidence','verify-evidence'),(LAB/'t1/build/images/collect-evidence','collect-evidence')]:
        send(PILOT,src,base+'/'+name)
def restore():
    state={}
    for crd in CRDS:
        assert not kub('get crd '+crd+' --ignore-not-found -o name').strip(),'a tool CRD appeared during the series: '+crd
    if (private/'rc-owned').exists():
        obj=kub('get runtimeclass '+rc+' -ojson --ignore-not-found')
        if obj:
            assert json.loads(obj)['metadata']['labels']['rg-s']==here.name.lower()
            kub('delete runtimeclass '+rc)
        state['runtimeclass_removed']=True
    if (private/'host-owned').exists():
        chk=ssh(worker,'sudo -n test -f /opt/rg-s/host.py',check=False)
        if not chk.returncode:
            state['config']=json.loads(ssh(worker,'sudo -n python3 -B /opt/rg-s/host.py restore').stdout)
    for resource in [ds,op]:
        if (private/('original-'+resource.split('/')[-1]+'.json')).exists():
            update(resource,None)
            state[resource]=True
    if (private/'host-owned').exists():
        ssh(worker,"sudo -n sh -c 'set -e; cd /opt/rg-s; rm -f -- initial.toml staged.toml startup-hook runtime host.py invocations.jsonl; rmdir /opt/rg-s; rm -f -- /run/rg-s/agent.sock; rmdir /run/rg-s'")
        (private/'host-owned').rename(private/'host-restored')
    state['cpus']=restore_cpus()        # user space allowed on all CPUs again, the same masks as before the series
    b=bpf()
    state['bpf']=dict(count=b['count'],types=b['types'],pins=b['pins'],lsm=len([x for x in b['named'] if x['type']=='lsm']))
    state['tool_pods']=tool_pods_on_worker()
    state['tool_crds']=[c for c in CRDS if kub('get crd '+c+' --ignore-not-found -o name').strip()]
    state['utc']=time.time_ns()
    write(here/'restored.json',state)
if __name__=='__main__':
    dict(stage=stage,restore=restore,upload=upload)[sys.argv[1]]()
