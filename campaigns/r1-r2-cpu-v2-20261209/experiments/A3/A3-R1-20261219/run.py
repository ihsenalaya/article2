"""Only invoke through the supervisor. Keep private connection data outside the export."""
import concurrent.futures as cf
import secrets,shlex,json,time,traceback,re,shutil,os,sys,tarfile,hashlib
from pathlib import Path
from transport import A,B,CP,PILOT,LAB,HERE,ssh,kub,send,close,channel
import clocks_legacy,plan,timing,verify
from verify import need,get,sha,digest
mode,session=sys.argv[1:]
need(re.fullmatch(r'\d{8}T\d{6}Z-solo',session),'session')
private=Path(os.environ['A3_PRIVATE'])
pub=Path(os.environ['A3_PUB'])
out=pub/'sessions'/session
build=get(HERE/'build.json')
lease=get(private/'lease.json')
need(lease['experiment']=='A3' and set(lease['roles'])=={PILOT,CP,A},'lease')
base='/var/tmp/rg-a3'
bin=base+'/bin'
AGENT="ghcr.io/ihsenalaya/runtimeguard-qcpu-agent@sha256:7c0981daffc9958160394b523edbe36492822b2bbaaa590c4483566d311584d6"
def beat(step):
    (private/'progress').touch()
    print(time.strftime('%H:%M:%S'),step,flush=True)
    with (out/'progress.jsonl').open('ab') as f:f.write(json.dumps(dict(utc=time.time(),step=step)).encode()+b'\n')
def encode(o):return json.dumps(o,sort_keys=True,allow_nan=False,indent=2).encode()+b'\n'
def save(p,obj):
    data=obj if type(obj)==bytes else encode(obj)
    tmp=p.with_suffix(p.suffix+'.partial')
    with tmp.open('xb') as f:
        f.write(data);f.flush();os.fsync(f.fileno())
    need(not p.exists(),'existing file')
    tmp.replace(p)
def lastpush():return json.loads((private.parent/'confirmed.jsonl').read_text().splitlines()[-1])
def check():
    need(time.time()-lastpush()['epoch']<1750,'publication overdue')
    need(shutil.disk_usage(out).free>400*2**20,'disk space')
    need(json.loads((LAB/'rgcc01-local/allocations.jsonl').read_bytes().splitlines()[-1])==lease,'ledger')
    need(time.time()+590<lease['start_cutoff'],'insufficient lease')
def poll(fn,seconds=200):
    deadline=time.monotonic()+seconds
    while True:
        try:
            ans=fn()
            if ans:return ans
        except Exception:
            if time.monotonic()>deadline:raise
        if time.monotonic()>deadline:raise RuntimeError('timeout '+fn.__name__)
        time.sleep(3)
def online(host):
    def info():
        lines=ssh(host,'hostname; uname -r; nproc; cat /proc/sys/kernel/random/boot_id; timedatectl show -p NTPSynchronized --value; df -B1 --output=avail /var/tmp | tail -1',timeout=18).decode().splitlines()
        if lines[4]!='yes':return
        need(lines[0]==host and lines[2]==('8' if host==A else '4') and int(lines[5])>2**30,'host shape')
        return dict(node=host,kernel=lines[1],cpu=int(lines[2]),boot=lines[3],synchronized=True)
    return poll(info)
def inspect_cluster(hosts=None):
    nodes=json.loads(kub('get nodes -ojson'))['items']
    healthy={v['metadata']['name']:v['status']['nodeInfo'] for v in nodes
             if any(c['type']=='Ready' and c['status']=='True' for c in v['status']['conditions'])}
    if set(healthy)!={A,CP}:return
    if hosts and any(healthy[n]['bootID']!=hosts[n]['boot'] for n in (A,CP)):return
    need(not kub('get runtimesecuritypolicies -A -oname').strip(),'active policies')
    need(not kub("get ns -oname | grep ^namespace/run-rgs- || true").strip(),'another experiment')
    agent=[]
    for pod in json.loads(kub('get pods -A --field-selector spec.nodeName='+A+' -ojson'))['items']:
        ns=pod['metadata']['namespace']
        need(ns in ('runtime-guard-agent-system','kube-system','calico-system','tigera-operator'),'nonlaboratory workload')
        if ns=='runtime-guard-agent-system' and not pod['metadata'].get('deletionTimestamp'):
            cs=pod['status'].get('containerStatuses',[])
            if not cs or not cs[0]['ready']:return
            c=cs[0]
            need(c['imageID']==AGENT,'unexpected baseline agent')
            agent.append(dict(uid=pod['metadata']['uid'],image=c['imageID'],cid=c['containerID'],restarts=c['restartCount']))
    if len(agent)!=1:return
    return dict(agent=agent[0],node={k:healthy[A][k] for k in ('kernelVersion','bootID','kubeletVersion','containerRuntimeVersion')})
def pack(folder,d):
    tmp=d/'archive.partial'
    files={}
    with tarfile.open(tmp,'w:gz',compresslevel=5) as tar:
        for p in sorted(folder.rglob('*')):
            if not p.is_file():continue
            raw=p.read_bytes()
            for word in (b'PRIVATE KEY',b'Bearer ',b'client-key-data',b'placement-token',b'PRIVATE_KEY_HEX'):
                need(word not in raw,'sensitive export')
            rel=p.relative_to(folder).as_posix()
            files[rel]=sha(raw);tar.add(p,arcname=rel)
    with tempfile.TemporaryDirectory() as test:verify.read_tar(tmp,Path(test),files)
    tmp.replace(d/'raw.tar.gz')
    save(d/'manifest.json',dict(sha256=digest(d/'raw.tar.gz'),members=files))
import tempfile
def unpack(line):
    if line.startswith(b'Z'):line=zlib.decompress(base64.b64decode(line[1:]))
    return json.loads(line)

def safe(data):
    for token in [b'placement-token',b'PRIVATE KEY',b'privateKeyHex',b'Bearer ',b'client-key-data',b'PRIVATE_KEY_HEX',b'AGENT_SIGNING_KEY_HEX']:
        if token in data:raise ValueError('unsuitable for public export')


import cluster,decisions,gzip,base64,zlib
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
shell='sudo -n sh -ec '
ctr='sudo -n ctr -n k8s.io images '
cri='sudo -n crictl --runtime-endpoint unix:///run/containerd/containerd.sock '
def capacity(n,boot):
    status=getnode()['status']
    if not any(c['type']=='Ready' and c['status']=='True' for c in status['conditions']):return
    if status['nodeInfo']['bootID']!=boot:return
    cpu=int(status['capacity']['cpu'])
    online=ssh(A,'cat /sys/devices/system/cpu/online').decode().strip()
    if cpu!=n or online!='0-'+str(n-1):return
    allocated=status['allocatable']['cpu']
    milli=int(allocated[:-1]) if allocated.endswith('m') else int(allocated)*1000
    if not (0<milli<=n*1000):return
    return dict(cpu=cpu,online=online,boot=boot,allocatable=allocated,pods=int(status['allocatable']['pods']),
                worker=A,allocator=status['nodeInfo']['kubeletVersion'])
def getnode():return json.loads(kub('get node '+A+' -ojson'))
def restrict(enable,boot):
    need(ssh(A,'cat /proc/sys/kernel/random/boot_id').decode().strip()==boot,'new worker boot')
    cmd='sudo -n python3 -IB '+bin+'/cpu.py '+('limit' if enable else 'restore')+' '+boot+' '+session
    result=json.loads(ssh(A,cmd,timeout=140))
    save(out/('cpu-'+result['operation']+'.json'),result)
    ssh(A,'sudo -n systemctl restart kubelet',timeout=115)
    return poll(lambda:capacity(2 if enable else 8,boot),155)
def cached():
    return json.loads(ssh(A,cri+'images -o json'))['images']
def tagged():
    return [v for v in cached() if build['tag'] in (v.get('repoTags') or [])]
def install_image():
    image=private.parent/'launcher.tar'
    need(digest(image)==build['tar_sha256'],'launcher bytes')
    need(not tagged(),'image tag occupied')
    send(A,image,base+'/data/launcher.tar',True)
    (private/'import').touch()
    ssh(A,ctr+'import '+base+'/data/launcher.tar',timeout=125)
    got=poll(tagged,25)
    need(len(got)==1 and got[0]['id']==build['image_id'],'image digest')
    return got[0]['id']
def inspect_ready(hosts):
    if not inspect_cluster(hosts):return
    first=cluster.baseline(A)
    if not first:return
    time.sleep(2)
    if first==cluster.baseline(A):return first
def stage():
    check()
    beat('waiting for SSH and synchronization')
    with cf.ThreadPoolExecutor(3) as pool:
        hosts={v['node']:v for v in pool.map(online,[PILOT,A,CP])}
    boot=hosts[A]['boot']
    save(out/'hosts.json',hosts)
    beat('checking current boot and reserved worker')
    before=poll(lambda:inspect_ready(hosts),310)
    before.update(poll(lambda:capacity(8,boot)))
    need(before['pods']>=80,'not enough pod capacity')
    leader=poll(cluster.manager,130)
    uid,t=cluster.read_template(A)
    need(t['containers'][0]['image']==AGENT,'agent changed')
    save(private/'prior.json',dict(uid=uid,template=t))
    save(out/'baseline.json',before)
    (private/'staging').touch()
    for h in [PILOT,A]:
        start=('sudo -n ' if h==A else '')
        create='mkdir -m755 '+base+' && echo '+session+' > '+base+'/owner && mkdir -m755 '+bin+' && mkdir -m700 '+base+'/data'
        ssh(h,start+'sh -ec '+shlex.quote(create))
        (private/(h+'.dir')).touch()
        for f in ('probe_private_clocks.py','replay_private_clocks.py','clocks_legacy.py',('worker.py' if h==A else 'pilot.py')):
            send(h,HERE/f,bin+'/'+f,h==A)
    beat('checking the workload and staging the cooperative launcher')
    workload=cluster.BASE['busybox']
    available=[v for v in cached() if workload in (v.get('repoDigests') or [])]
    need(len(available)==1,'busybox not cached')
    send(A,HERE/'cpu.py',bin+'/cpu.py',True)
    launcher=install_image()
    hardware=ssh(A,"LC_ALL=C lscpu -e=CPU,SOCKET,CORE,ONLINE; grep '^MemTotal:' /proc/meminfo; readlink /proc/self/ns/time").decode().splitlines()
    pre=dict(hosts=hosts,worker_boot=boot,pilot_boot=hosts[PILOT]['boot'],baseline=before,
        source=lastpush()['sha'],utc=time.time(),leader=leader,workload=workload,hardware=hardware,
        workload_image=available[0]['id'],launcher=launcher,build=build,
        scheduler_public=get(LAB/'scheduler.keys.json')['PUBLIC_KEY_HEX'],
        sources={p.name:digest(p) for p in HERE.glob('*.py') if not p.name.startswith('test_')})
    save(out/'preflight.json',pre)
    save(private/'archive.key',secrets.token_bytes(32))
    clocks_legacy.sample([A],out,'admission')
    timing.check_burst(out,'admission',boot,pre['pilot_boot'])
    cluster.idle([A])
    beat('reconfiguring worker A for two online CPUs')
    (private/'restricted').touch()
    cap=restrict(True,boot)
    beat('confirmed two CPUs in Linux and Kubernetes, selecting audit')
    (private/'instrument').touch()
    patch=cluster.switch(A,get(private/'prior.json'))
    inspected=poll(cluster.audit,155)
    need(cap==capacity(2,boot),'CPU capacity changed')
    save(out/'setup.json',dict(session=session,patch=patch,**cap,**inspected))
    beat('audit profile ready')


def allocate(folder,req):
    ns=req['namespace']
    meta=dict(name=ns,labels={'a3-owner':session})
    resource=dict(apiVersion='v1',kind='Namespace',metadata=meta)
    (private/ns).touch()
    response=json.loads(kub('create -ojson -f -',body=encode(resource)))
    save(folder/'namespace.json',dict(namespace=ns,uid=response['metadata']['uid'],labels=meta['labels']))
    poll(lambda:kub('-n '+ns+' get sa default -o name') and kub('-n '+ns+' get cm kube-root-ca.crt -o name'),30)
    rbac='rbac.authorization.k8s.io'
    meta=dict(name='a3-launcher',namespace=ns)
    role=dict(apiVersion=rbac+'/v1',kind='Role',metadata=meta,rules=[dict(apiGroups=['aiops.imperium.io'],
        resources=['runtimesecuritypolicies'],resourceNames=req['names'],verbs=['get'])])
    binding=dict(apiVersion=rbac+'/v1',kind='RoleBinding',metadata=meta,
        subjects=[dict(kind='ServiceAccount',name='default',namespace=ns)],
        roleRef=dict(kind='Role',apiGroup=rbac,name='a3-launcher'))
    access=dict(apiVersion='v1',kind='List',items=[role,binding])
    kub('create -f -',body=encode(access))
    save(folder/'access.json',access)
def clear(ns):
    need(re.fullmatch(r'run-rgs-a3-[0-9a-f]{12}',ns) and (private/ns).exists(),'namespace ownership')
    data=kub('get namespace '+ns+' -ojson --ignore-not-found')
    if data:
        need(json.loads(data)['metadata']['labels']['a3-owner']==session,'namespace changed')
        kub('delete namespace '+ns+' --wait=true --timeout=150s',timeout=175)
    time.sleep(2)
    for i in range(45):
        evidence=json.loads(kub('get runtimeplacementevidences -n aiops-system -o json'))['items']
        remnants=[e for e in evidence if e.get('spec',{}).get('targetRef',{}).get('namespace')==ns]
        if remnants:
            names=[v['metadata']['name'] for v in remnants]
            need(all(re.fullmatch(ns[4:]+'-[0-9]{3}',n) and v['spec']['policyRef']==v['spec']['targetRef']=={'name':n,'namespace':ns} for n,v in zip(names,remnants)),'report ownership')
            raw=encode(remnants)
            safe(raw)
            save(out/'attempts'/ns[-12:]/('reports-'+str(time.time_ns())+'.json.gz'),gzip.compress(raw))
            kub('-n aiops-system delete runtimeplacementevidences '+' '.join(names)+' --wait=true --timeout=120s',timeout=145)
        elif not kub('get runtimesecuritypolicies -A -oname').strip() and not kub('get namespace '+ns+' --ignore-not-found -o name').strip():
            cluster.idle([A])
            (private/ns).unlink()
            return dict(namespace=ns,cleared=True,utc=time.time())
        time.sleep(1)
    raise RuntimeError('residual resources')
def restore():
    beat('restoration')
    pre=get(out/'hosts.json')
    boot=pre[A]['boot']
    steps={}
    errors={}
    def perform(k,fn):
        try:steps[k]=fn()
        except Exception as exc:
            traceback.print_exc()
            errors[k]=type(exc).__name__
    for f in private.glob('run-rgs-a3-*'):perform(f.name,lambda:clear(f.name))
    if (private/'restricted').exists():
        perform('capacity',lambda:restrict(False,boot))
    if (private/'instrument').exists():
        perform('agent_template',lambda:cluster.switch(A,get(private/'prior.json'),True))
    if (private/'import').exists():
        def remove():
            have=tagged()
            if have:
                need(len(have)==1 and have[0]['id']==build['image_id'],'image changed')
                ssh(A,ctr+'remove '+build['tag'])
                poll(lambda:not tagged(),25)
            return True
        perform('image_removed',remove)
    perform('baseline',lambda:poll(lambda:inspect_ready(pre),180))
    perform('worker',lambda:poll(lambda:capacity(8,boot),100))
    if (out/'preflight.json').exists():
        def closing():
            clocks_legacy.sample([A],out,'closure')
            return timing.check_burst(out,'closure',boot,pre[PILOT]['boot'])
        perform('clock',closing)
    for h in [A,PILOT]:
        if (private/(h+'.dir')).exists():
            def release():
                command="""import sys,shutil
from pathlib import Path
p=Path('/var/tmp/rg-a3')
assert not p.is_symlink() and p.resolve()==p and (p/'owner').read_text().strip()==sys.argv[1]
assert all(d.name in ('launcher.tar','channels.json') for d in (p/'data').iterdir())
shutil.rmtree(p)
assert not p.exists()"""
                ssh(h,('sudo -n ' if h==A else '')+'python3 -IBc '+shlex.quote(command)+' '+session)
                return True
            perform(h,release)
    save(out/'restored.json',dict(restored=not errors,cpu=steps.get('worker',{}).get('cpu'),errors=errors,steps=steps))
    need(not errors,'incomplete restoration')
    beat('restored and verified')


def precheck():
    check()
    setup=get(out/'setup.json')
    cluster.idle([A])
    state=capacity(2,setup['boot'])
    need(state and cluster.agent(A)==setup['agent'],'worker capacity or agent drift')
    # Both reads travel from the pilot to the respective host via the private subnet.
    state['connectivity']={h:ssh(h,'hostname && cat /proc/sys/kernel/random/boot_id').decode().splitlines() for h in [CP,A]}
    for h,v in state['connectivity'].items():need(v==[h,get(out/'hosts.json')[h]['boot']],'peer boot')
    state['agent']=setup['agent']
    return state

def submit(folder,req,clock):
    c=channel(PILOT,'timeout 445 python3 -Bu '+bin+'/pilot.py',timeout=405)
    ids={}
    closed=False
    vault=AESGCM((private/'archive.key').read_bytes())
    try:
        with (folder/'pilot.jsonl').open('xb') as journal:
            def write(data):
                raw=json.dumps(data,separators=(',',':')).encode()
                safe(raw)
                journal.write(raw+b'\n')
                journal.flush()
            for raw in c.makefile('rb',65536):
                msg=unpack(raw)
                kind=msg['kind']
                if kind!='request':
                    write(msg)
                    if kind=='created':
                        ids[msg['name']]=msg['uid']
                        if not clock.is_set():clock.set()
                    if kind=='submitted':beat(req['id']+' submitted '+str(msg['count']))
                    if kind=='observed':beat(req['id']+' collecting launcher records')
                    if kind=='closed':closed=True
                    if kind=='error':beat(req['id']+' API '+msg['exception']+' L'+str(msg['location']))
                    continue
                op=msg['op']
                if op=='slot':val=req
                elif op=='sign':
                    need(msg['items']==ids and set(ids)==set(req['names']) and len(set(ids.values()))==req['concurrency'],'decision binding')
                    val=[decisions.issue(req['namespace'],n,ids[n],A,LAB/'scheduler.keys.json') for n in req['names']]
                    nonce=secrets.token_bytes(12)
                    enc=nonce+vault.encrypt(nonce,json.dumps(val).encode(),req['id'].encode())
                    save(private/(sha(enc)+'.gcm'),enc)
                    write(dict(kind='batch',sha256=sha(enc),items=ids))
                else:raise ValueError('request')
                c.sendall(json.dumps(val,separators=(',',':')).encode()+b'\n')
        err=c.makefile_stderr('rb').read()
        if err:save(private/('pilot-stderr-'+req['id']),err)
        need(c.recv_exit_status()==0 and closed,'API collection interrupted')
    finally:c.close()

import threading
def acquire(folder,req):
    save(folder/'before.json',precheck())
    allocate(folder,req)
    clocks_legacy.sample([A],folder,'before')
    w=channel(A,'sudo -n python3 -Bu '+bin+'/worker.py '+req['id'],timeout=150)
    msg=w.makefile('rb',65536)
    try:
        ready=json.loads(msg.readline())
        save(folder/'ready.json',ready)
        need(ready['ready'],'worker tracing failed')
        gate=threading.Event()
        def during():
            if gate.wait(115):clocks_legacy.sample([A],folder,'during')
        try:
            with cf.ThreadPoolExecutor(1) as pool:
                probe=pool.submit(during)
                try:submit(folder,req,gate)
                finally:
                    gate.set()
                    probe.result()
        finally:
            w.sendall(b'stop\n')
            w.shutdown_write()
            final=json.loads(msg.readline())
            save(folder/'finish.json',final)
            need(w.recv_exit_status()==0 and final['ok'],'lifecycle collection incomplete')
    finally:
        if w.exit_status_ready():
            err=w.makefile_stderr('rb').read()
            if err:save(private/('worker-stderr-'+req['id']),err)
        w.close()
    clocks_legacy.sample([A],folder,'after')
    s=get(out/'setup.json')
    agent=cluster.agent(A)
    save(folder/'at-end.json',dict(capacity=capacity(2,s['boot']),agent=agent))
    need(agent==s['agent'],'agent drift')
def count(folder):
    f=folder/'pilot.jsonl'
    return sum(json.loads(line)['kind']=='created' for line in f.read_bytes().splitlines()) if f.exists() else 0
def attempt(phase,b,retry):
    code=secrets.token_hex(6)
    d=out/'attempts'/code;d.mkdir(parents=True)
    folder=private/('data-'+code);folder.mkdir()
    slot=plan.slots()[b-1]
    ns='run-rgs-a3-'+code
    key=dict(phase=phase,**slot,id=code,retry_of=retry)
    req=dict(**key,start_utc=time.time(),namespace=ns,generation='current-verified-for-uid',interval_ms=100,
             sources={f:digest(HERE/f) for f in ('pilot.py','worker.py','run.py','verify.py')},
             launcher=build['tag'],workload=get(out/'preflight.json')['workload'],
             names=[f"rgs-a3-{code}-{i:03d}" for i in range(slot['concurrency'])])
    save(folder/'plan.json',req);save(d/'plan.json',req)
    beat(code+' '+phase+' slot '+str(b)+' N='+str(slot['concurrency']))
    try:
        try:acquire(folder,req)
        finally:pack(folder,d)
        v=verify.replay(d)
        save(d/'qualified.json',v)
        n=len(v['rows'])
        need(n==slot['concurrency']==count(folder),'incomplete wave')
        beat(code+' verified '+str(n)+' launcher records, clearing wave')
        save(d/'cleanup.json',clear(ns))
        save(d/'result.json',dict(**key,status='accepted',reason=None,utc=time.time(),created=n))
        beat(code+' '+phase+' slot '+str(b)+' accepted '+str(n))
        return code
    except Exception as exc:
        traceback.print_exc()
        frame=traceback.extract_tb(exc.__traceback__)[-1]
        why=f'{type(exc).__name__} in {frame.name} L{frame.lineno}'
        if isinstance(exc,(ValueError,RuntimeError,AssertionError)) and re.fullmatch(r'[A-Za-z0-9 ._/-]{1,140}',str(exc)):
            why+=' '+str(exc)
        save(d/'result.json',dict(**key,status='excluded',reason=why,utc=time.time(),created=count(folder)))
        beat(code+' held '+why)
        raise
def histories(phase,b):
    rows=[get(p) for p in pub.glob('sessions/*/attempts/*/result.json') if phase=='primary' or p.is_relative_to(out)]
    return sorted([r for r in rows if r['phase']==phase and r['slot']==b],key=lambda r:r['utc'])
def run(phase,b):
    earlier=histories(phase,b)
    if earlier and earlier[-1]['status']=='accepted':return earlier[-1]['id']
    return attempt(phase,b,earlier[-1]['id'] if earlier else None)
def calibration():
    pil=run('pilot',1)
    diag=run('pilot',11)
    save(out/'calibrated.json',dict(attempts=[pil,diag],utc=time.time()))
    beat('calibrated')
    end=time.monotonic()+500
    while not (private/'pilot-reviewed').exists():
        if time.monotonic()>end:raise TimeoutError('calibration review timeout')
        time.sleep(2)
def remaining():
    for b in range(1,16):
        run('primary',b)
    beat('segment finished')
try:
    if mode=='collect':
        stage();calibration();remaining()
    elif mode=='restore':restore()
    elif mode=='resume':
        check()
        for f in private.glob('run-rgs-a3-*'):
            d=out/'attempts'/f.name[-12:]
            need(get(d/'result.json')['status']=='excluded','unclosed attempt')
            if not (d/'cleanup.json').exists():save(d/'cleanup.json',clear(f.name))
        if not (out/'calibrated.json').exists():calibration()
        need((private/'pilot-reviewed').exists(),'calibration gate')
        remaining()
    else:raise ValueError(mode)
except Exception as exc:
    if not (out/'hold.json').exists():save(out/'hold.json',dict(utc=time.time(),mode=mode,reason=type(exc).__name__))
    raise
finally:close()

