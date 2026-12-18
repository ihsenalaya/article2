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
IMPORTED={'baseline-agent':'baseline','revision-agent':'revision'}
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
            if arm=='revision':
                c['args'].append('--node-key-dir=/rg-identity')
                c['env']=[e for e in c['env'] if e['name']!='AGENT_SIGNING_KEY_HEX']
                c['env'].append(dict(name='RG_S_GATE',value='required'))
                for name,mount,host in [('identity','/rg-identity',keydir),('gate','/run/rg-s','/run/rg-s')]:
                    c['volumeMounts'].append(dict(name='rg-'+name,mountPath=mount))
                    target['volumes'].append(dict(name='rg-'+name,hostPath=dict(path=host,type='Directory')))
    maintenance=None
    if template!=target:
        assert template==old or template['containers'][0]['image'] in [images[v+'-'+role] for v in ['revision','baseline']]+([archived_image] if role=='agent' else [])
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
    assert arm=='revision'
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
STATE=private/'config.json'
CRDS=('tracingpolicies.cilium.io','tracingpoliciesnamespaced.cilium.io')
def current_config():
    if STATE.exists():return json.loads(STATE.read_text())['config']
    return 'C0' if parked() else 'C1'      # after the stage the agent runs with the first mode of the protocol
def tool_pods_on_worker():
    items=json.loads(kub('get pods -A --field-selector spec.nodeName='+worker+' -ojson'))['items']
    return sorted([p['metadata']['namespace'],p['metadata']['name'],p['status'].get('phase'),all(c.get('ready') for c in p['status'].get('containerStatuses',[])),sum(c.get('restartCount',0) for c in p['status'].get('containerStatuses',[]))] for p in items
                  if p['metadata']['namespace'] in ('runtime-guard-agent-system','kubearmor') or p['metadata']['name'].startswith('runtimeguard-r1r2-tetragon-'))
def verify_config(config):
    """The worker is in the configuration and in no other: the pods of the tools, the loaded programs."""
    import e78model
    b=bpf();assert b['rc']==0
    pods=tool_pods_on_worker()
    lsm=[x for x in b['named'] if x['type']=='lsm']
    rg=rg_loaded(b)
    kinds=dict(rg=[p for p in pods if p[0]=='runtime-guard-agent-system'],tetragon=[p for p in pods if p[1].startswith('runtimeguard-r1r2-tetragon-')],kubearmor=[p for p in pods if p[0]=='kubearmor'])
    want=e78model.INFO[config]['tool']
    for tool,found in kinds.items():
        want_tool=(tool==want) or (tool=='rg' and want=='rg')
        if want_tool:assert found and all(p[2]=='Running' and p[3] for p in found),(config,tool,found)
        else:assert not found,(config,tool,found)
    assert rg==(want=='rg'),'RuntimeGuard programs'
    # the LSM programs of Tetragon and KubeArmor are loaded when their rules are created (in the slot); the arming probes prove that they are in force
    if want is None:assert not lsm and b['count']<=30,'programs of a tool remain'
    return dict(config=config,pods=pods,lsm=len(lsm),programs=b['count'],types=b['types'],pins=b['pins'])
def configure(config,step=None):
    """Put the worker in `config` (idempotent). Returns the record kept with the slot."""
    import e78model,tools
    step=step or (lambda label:None)
    assert config in e78model.CONFIGS
    t0=time.time()
    cur=current_config()
    info,old=e78model.INFO[config],e78model.INFO[cur]
    if cur!=config:
        if old['tool']=='rg' and info['tool']=='rg':
            select('revision',info['rg']);step('rg-flags')
        else:
            if old['tool']=='rg':park();step('rg-parked')
            elif old['tool']:tools.remove(old['tool'],step)
            if info['tool']=='rg':select('revision',info['rg']);step('rg-up')
            elif info['tool']:
                if tools.present(info['tool']) or tools.applied(info['tool']):tools.remove(info['tool'],step)     # an interrupted switch: start again from nothing
                tools.install(info['tool'],step)
        time.sleep(20)              # the tool settles (it scans the running containers when it starts)
        step('settled')
    state=verify_config(config)
    state.update(previous=cur,switched=cur!=config,seconds=round(time.time()-t0,1),utc=time.time_ns())
    tmp=STATE.with_suffix('.tmp');tmp.write_text(json.dumps(dict(config=config,utc=state['utc'])));tmp.replace(STATE)
    return state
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
    write(here/'keys.json',dict(baseline=get_keys(worker)['PUBLIC_KEY_HEX'],revision=revision))
    print('loading pinned images')
    with cf.ThreadPoolExecutor(3) as pool:
        list(pool.map(transfer,[(worker,'revision-agent'),(CP,'revision-manager')]))
    data=json.loads(ssh(worker,'sudo -n crictl --runtime-endpoint unix:///run/containerd/containerd.sock images -o json').stdout)
    load_app_images()
    import tools
    for t in ('tetragon','kubearmor'):
        assert not tools.applied(t),t+' already installed'
    assert not kub('get namespace kubearmor --ignore-not-found -o name').strip(),'kubearmor namespace present'
    assert not any(kub('get crd '+c+' --ignore-not-found -o name').strip() for c in CRDS+('kubearmorpolicies.security.kubearmor.com',)),'tool CRDs already present'
    (private/'tools-owned').touch()
    for t in ('tetragon','kubearmor'):tools.load_images(t)
    print('staging additional runtime')
    cfg=json.loads(ssh(worker,'sudo -n python3 -B /opt/rg-s/host.py install').stdout)
    write(here/'runtime.json',cfg)
    kub('create -f -',json.dumps(dict(apiVersion='node.k8s.io/v1',kind='RuntimeClass',metadata=dict(name=rc,labels={'rg-s':here.name.lower()}),handler=rc,scheduling=dict(nodeSelector={'kubernetes.io/hostname':worker}))).encode())
    (private/'rc-owned').touch()
    for h in [worker,PILOT]:ssh(h,'mkdir -m 755 '+base)
    upload()
    print('starting revision agent')
    select('revision','poll-100')
    result=inspect()
    write(here/'enrolled.json',result)
    print('revision verified')
def build_c(source,dest):
    """Static C binaries, reproducible: one source file, fixed flags, no interpreter."""
    sp.run(['gcc','-static','-O2','-s','-fno-ident','-Wall','-Werror','-pthread','-o',str(dest),str(source)],check=True)
    assert 'INTERP' not in sp.check_output(['readelf','-l',str(dest)],text=True)
    return hashlib.sha256(Path(dest).read_bytes()).hexdigest()
def tools_static():
    """The two static binaries of the client side (the probe helper and the witness program). A rebuild must reproduce the frozen digests exactly."""
    out={}
    for name in STATIC:
        dest=private/name
        if not dest.exists():build_c(here/(name+'.c'),dest)
        digest=hashlib.sha256(dest.read_bytes()).hexdigest()
        assert digest==images[name+'_sha256'],name+' differs from the frozen build'
        out[name]=dest
    return out
STATIC=('e6p','emark')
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
COMPS=('nginx','postgres','redis','cpu','golang','wrk')
def upload():
    import e78model,tempfile
    built=tools_static()
    for src,name in [(here/'worker.py','worker.py'),(here/'probe_private_clocks.py','probe_private_clocks.py'),(here/'rcfg.py','rcfg.py'),(built['e6p'],'e6p')]:
        send(worker,src,base+'/'+name)
    ssh(worker,'mkdir -p -m 755 %s/e5/www'%base)
    for p in sorted(p for p in (here/'e78files').rglob('*') if p.is_file()):
        send(worker,p,base+'/e5/'+str(p.relative_to(here/'e78files')))
    ssh(worker,'chmod -R a+rX %s/e5'%base)
    # Fixture trees of the host: the witness program and a harmless file (x), the fake credential file and the fake protected file (c), the marker directory (m)
    import e6model
    with tempfile.TemporaryDirectory() as work:
        w=Path(work)
        for sub in ('x','c'):(w/sub).mkdir()
        shutil.copyfile(built['emark'],w/'x'/'emark')
        (w/'x'/'benign').write_bytes(e6model.BENIGN_BYTES)
        (w/'c'/'credentials').write_bytes(e6model.CRED_BYTES)
        (w/'c'/'protected').write_bytes(e6model.PROT_BYTES)
        (w/'protected.orig').write_bytes(e6model.PROT_BYTES)
        ssh(worker,'mkdir -p -m 755 %s/x %s/c && mkdir -p -m 777 %s/m && chmod 777 %s/m'%(base,base,base,base))
        for sub in ('x','c'):
            for f in sorted((w/sub).iterdir()):send(worker,f,base+'/'+sub+'/'+f.name)
        send(worker,w/'protected.orig',base+'/protected.orig')
        ssh(worker,'chmod 755 %s/x/emark %s/e6p && chmod 644 %s/x/benign %s/c/credentials %s/protected.orig && chmod 666 %s/c/protected'%((base,)*6))
    for src,name in [(here/'namespace_ready.py','namespace_ready.py'),(here/'pilot.py','pilot.py'),(here/'isolated.py','isolated.py'),(here/'images.json','images.json'),(here/'probe_private_clocks.py','probe_private_clocks.py'),
                     (here/'e5model.py','e5model.py'),(here/'e5apps.py','e5apps.py'),(here/'e6model.py','e6model.py'),(here/'e78model.py','e78model.py'),(here/'resolved.json','resolved.json'),(here/'e6p.c','e6p.c'),(here/'emark.c','emark.c'),
                     (here/'profiles.json','profiles.json'),(here/'rcfg.py','rcfg.py'),(campaign/'scripts/appraise_evidence.py','appraise_evidence.py'),(TOOLS/'revision-verify-evidence','verify-evidence'),(LAB/'t1/build/images/collect-evidence','collect-evidence')]:
        send(PILOT,src,base+'/'+name)
def restore():
    state={}
    import tools
    for tool in ('tetragon','kubearmor'):
        if tools.applied(tool) or (tool=='kubearmor' and kub('get namespace kubearmor --ignore-not-found -o name').strip()):
            tools.remove(tool);state[tool+'_removed']=True
    for crd in CRDS:
        if kub('get crd '+crd+' --ignore-not-found -o name').strip() and (private/'tools-owned').exists():
            kub('delete crd '+crd);state['crd_'+crd]=True
    for crd in ('kubearmorpolicies.security.kubearmor.com','kubearmorhostpolicies.security.kubearmor.com','kubearmorclusterpolicies.security.kubearmor.com','kubearmornetworkpolicies.security.kubearmor.com'):
        if kub('get crd '+crd+' --ignore-not-found -o name').strip() and (private/'tools-owned').exists():
            kub('delete crd '+crd);state['crd_'+crd]=True
    if (private/'tools-owned').exists():
        pins=ssh(worker,'sudo -n ls /sys/fs/bpf').stdout.decode().split()
        if 'tetragon' in pins:ssh(worker,'sudo -n sh -c "rm -f -- /sys/fs/bpf/tetragon/policy_filter_maps; rmdir /sys/fs/bpf/tetragon"',check=False)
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
    b=bpf()
    state['bpf']=dict(count=b['count'],types=b['types'],pins=b['pins'],lsm=len([x for x in b['named'] if x['type']=='lsm']))
    state['tool_pods']=tool_pods_on_worker()
    state['tool_crds']=[c for c in CRDS if kub('get crd '+c+' --ignore-not-found -o name').strip()]
    state['utc']=time.time_ns()
    write(here/'restored.json',state)
if __name__=='__main__':
    dict(stage=stage,restore=restore,upload=upload)[sys.argv[1]]()
