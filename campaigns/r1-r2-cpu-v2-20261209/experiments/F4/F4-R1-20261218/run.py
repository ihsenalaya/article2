"""Controller for an exclusive F4 segment. Launch through power.py only."""
import os,sys,time,json,threading,traceback,hashlib,tarfile,shutil,base64,zlib,secrets,re,gzip
import concurrent.futures as cf
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from transport import *
import setup_legacy,clocks_legacy,decisions,f4_plan,retire
if not __debug__:raise RuntimeError('checks required')
action,session=sys.argv[1:]
assert re.fullmatch(r'\d{8}T\d{6}Z-(solo|split)',session)
private=Path(os.environ['F4_PRIVATE'])
pub=Path(os.environ['F4_PUB'])
out=pub/'sessions'/session
lease=json.loads((private/'lease.json').read_bytes())
workers=[A];assert session.endswith('-solo')
assert set(lease['roles'])==set([CP,PILOT,*workers])
nsdir='/var/tmp/rg-f4'
bin=nsdir+'/bin'
NS=10**9
def beat(msg):
    (private/'progress').touch()
    print(time.strftime('%H:%M:%S'),msg,flush=True)
    # Never rename over a file that a concurrent Windows Git reader can hold.
    # These are display messages. The supervisor uses the private mtime above.
    try:
        with (out/'progress.jsonl').open('ab') as progress:
            progress.write(json.dumps(dict(utc=time.time(),step=msg)).encode()+b'\n')
    except PermissionError:
        print('public progress temporarily unavailable',flush=True)
def save(p,v):
    tmp=p.with_suffix('.partial')
    tmp.write_bytes(v if isinstance(v,bytes) else json.dumps(v,indent=2,allow_nan=False).encode()+b'\n')
    for i in range(31):
        try:
            tmp.replace(p)
            break
        except PermissionError:
            if i==30:raise
            time.sleep(.15)
def lastpush():
    return json.loads((private.parent/'confirmed.jsonl').read_text().splitlines()[-1])
def check():
    assert time.time()-lastpush()['epoch']<1750,'publication overdue'
    assert shutil.disk_usage(out).free>370*2**20,'insufficient spool space'
    last=json.loads((LAB/'rgcc01-local/allocations.jsonl').read_text().splitlines()[-1])
    assert last==lease and last['event']=='open'
def multi(fn,items):
    with cf.ThreadPoolExecutor(5) as pool:return list(pool.map(fn,items))
def online(host):
    for i in range(60):
        try:
            raw=ssh(host,"hostname; uname -r; nproc; cat /proc/sys/kernel/random/boot_id; timedatectl show -p NTPSynchronized --value; df -B1 --output=avail /var/tmp | tail -1",timeout=12).decode().splitlines()
            assert raw[0]==host and raw[2]==('8' if host in workers else '4') and raw[4]=='yes' and int(raw[5])>2**30
            assert raw[1] in {'6.8.0-1064-azure','6.8.0-1074-azure','6.8.0-1077-azure'}
            return raw
        except Exception:
            if i>=59:raise
            time.sleep(3)
def stage():
    check()
    assert hashlib.sha256((BUILD/'revision-verify-evidence').read_bytes()).hexdigest()=='46d155d7484dbb70e96876431c97eed945d2dc869012285c413528ef804e0566'
    beat('waiting for SSH and time sync')
    hosts=[PILOT,CP,*workers]
    verified=multi(online,hosts)
    for i in range(80):
        try:
            nodes=json.loads(kub('get nodes -o json'))['items']
            ok=[v['metadata']['name'] for v in nodes if any(c['type']=='Ready' and c['status']=='True' for c in v['status']['conditions'])]
            if set(ok)==set([CP,*workers]):break
        except Exception:pass
        time.sleep(3)
    else:raise RuntimeError('cluster readiness')
    assert not kub('get runtimesecuritypolicies -A -oname').strip()
    assert not kub('get ns -oname | grep ^namespace/run-rgs- || true').strip()
    pre=dict(hosts=verified,nodes=ok,source=lastpush()['sha'],app=decisions.IMAGE,
             pilot_sha256=hashlib.sha256((HERE/'pilot.py').read_bytes()).hexdigest(),
             verifier_sha256=hashlib.sha256((LAB/'s-r2-offline-20261216/all/bin/revision-verify-evidence').read_bytes()).hexdigest(),
             scheduler_public=json.loads((LAB/'scheduler.keys.json').read_bytes())['PUBLIC_KEY_HEX'])
    save(out/'preflight.json',pre)
    beat('staging measurements')
    (private/'staging').touch()
    for h in [PILOT,*workers]:
        ssh(h,f'mkdir -m755 {nsdir} && echo {session} > {nsdir}/owner && mkdir -m755 {bin} {nsdir}/run')
        (private/(h+'.dir')).touch()
    send(PILOT,HERE/'pilot.py',bin+'/pilot.py')
    send(PILOT,HERE/'pins.json',bin+'/pins.json')
    send(PILOT,LAB/'s-r2-offline-20261216/all/bin/revision-verify-evidence',bin+'/verify-evidence')
    for script in ('worker.py','profile_read.py','f4_worker.py'):send(A,HERE/script,bin+'/'+script)
    clocks_legacy.install(workers)
    save(out/'clock-check.json',clocks_legacy.sample(workers,out,'admission'))
    beat('check baseline and install audit profile')
    save(private/'archive.key',secrets.token_bytes(32))
    setup_legacy.setup(private,out,session)
    beat('setup ready')
    enroll()

def clear(ns,uid=None):
    assert re.fullmatch('run-rgs-f4-[a-f0-9]{12}',ns)
    obj=kub(f'get namespace {ns} -ojson --ignore-not-found')
    if obj:
        assert json.loads(obj)['metadata']['labels']['f4-owner']==session
        kub('delete namespace '+ns+' --wait=true --timeout=150s',timeout=170)
    time.sleep(2.2)
    for i in range(60):
        ev=json.loads(kub('get runtimeplacementevidences -n aiops-system -o json'))['items']
        remnants=[v for v in ev if v.get('spec',{}).get('targetRef',{}).get('namespace')==ns]
        if remnants:
            names=[v['metadata']['name'] for v in remnants]
            assert all(re.fullmatch(ns[4:]+'-[0-9]{3}',n) and v['spec']['policyRef']==v['spec']['targetRef']=={'name':n,'namespace':ns} for n,v in zip(names,remnants))
            if uid:
                assert all(v.get('status',{}).get('podUID')==uid and v['metadata']['name']==ns[4:]+'-000'
                           for v in remnants),'unexpected report identity'
            raw=json.dumps(remnants,separators=(',',':')).encode()
            safe(raw)
            save(out/(ns+'-'+str(time.time_ns())+'.json.gz'),gzip.compress(raw))
            kub('-n aiops-system delete runtimeplacementevidences '+' '.join(names)+' --wait=true --timeout=150s',timeout=200)
        if not remnants and not kub('get runtimesecuritypolicies -A -oname').strip():return
        time.sleep(1)
    raise RuntimeError('residual resources')
def restore():
    beat('restoration')
    errors=[]
    for f in private.glob('run-rgs-f4-*'):
        try:clear(f.name);f.unlink()
        except Exception as e:errors.append(str(e))
    if (private/'staging').exists():
        try:setup_legacy.restore(private,out,session)
        except Exception:
            traceback.print_exc()
            errors.append('restore')
    for h in [*workers,PILOT]:
        if (private/(h+'.dir')).exists():
            try:
                ssh(h,f"test ! -L {nsdir} && test \"$(cat {nsdir}/owner)\" = {session} && sudo -n python3 -c 'import shutil;shutil.rmtree(\"{nsdir}\")'")
            except Exception as e:errors.append(str(e))
    assert not errors,errors
    beat('restored')
def unpack(line):
    if line.startswith(b'Z'):line=zlib.decompress(base64.b64decode(line[1:]))
    return json.loads(line)

def safe(data):
    for token in [b'placement-token',b'PRIVATE KEY',b'privateKeyHex',b'Bearer ',b'client-key-data',b'PRIVATE_KEY_HEX',b'AGENT_SIGNING_KEY_HEX']:
        if token in data:raise ValueError('unsuitable for public export')

def archive(folder,d):
    members={}
    with tarfile.open(d/'observation.partial','w:gz',compresslevel=6) as tar:
        for p in sorted(folder.rglob('*')):
            if p.is_file():
                raw=p.read_bytes()
                safe(raw)
                rel=p.relative_to(folder).as_posix()
                members[rel]=hashlib.sha256(raw).hexdigest()
                tar.add(p,arcname=rel)
    path=d/'raw.tar.gz'
    (d/'observation.partial').replace(path)
    with tarfile.open(path,'r:gz') as f:
        assert members=={m.name:hashlib.sha256(f.extractfile(m).read()).hexdigest() for m in f}
    save(d/'manifest.json',dict(sha256=hashlib.sha256(path.read_bytes()).hexdigest(),members=members))
    for f in ('events.csv','uid.csv'):
        if (folder/f).exists():shutil.copyfile(folder/f,d/f)

def read(p):return json.loads(p.read_bytes())
def stamp():return json.loads(ssh(A,setup_legacy.WORK+'stamp'))
def node_view(name,pre=False):
    first=stamp()
    status=json.loads(kub('get node '+A+' -ojson'))['status']
    pods=json.loads(kub('get pods -A --field-selector spec.nodeName='+A+' -ojson'))['items']
    props=['cpu','pods']
    last=stamp()
    assert first['boot_id']==last['boot_id']==status['nodeInfo']['bootID']==read(out/'setup.json')['node']['boot']
    result=dict(session=session,attempt=name,node=A,boot_id=first['boot_id'],
                read_ns=[first['read_ns'][0],last['read_ns'][1]],max_pods=int(status['capacity']['pods']),
                capacity={k:status['capacity'][k] for k in props},allocatable={k:status['allocatable'][k] for k in props},
                occupancy=[dict(uid=p['metadata']['uid'],namespace=p['metadata']['namespace'],name=p['metadata']['name'],
                                phase=p['status']['phase']) for p in pods])
    if pre:
        system=sum(x['namespace'] in (setup_legacy.DS,'kube-system','calico-system','tigera-operator') for x in result['occupancy'])
        result.update(system_pods=system,other_pods=len(pods)-system,previous_absent=True)
        assert not result['other_pods'] and result['max_pods']==110
    return result


def enroll():
    cfg=json.loads(kub('get --raw /api/v1/nodes/'+A+'/proxy/configz'))['kubeletconfig']
    assert cfg['maxPods']==110
    meta=ssh(A,"LC_ALL=C lscpu | grep -E '^(Model name|CPU.s.:|Thread.s. per core|Core.s. per socket|Hypervisor vendor|Virtualization type|Socket.s.|Architecture):? '; grep '^MemTotal:' /proc/meminfo").decode().splitlines()
    cached=json.loads(ssh(A,"sudo -n crictl --runtime-endpoint unix:///run/containerd/containerd.sock images -o json"))
    matches=[m for m in cached['images'] if decisions.IMAGE in (m.get('repoDigests') or [])]
    assert len(matches)==1,'qualified generator image not cached'
    record=read(out/'preflight.json')
    record.update(hardware=meta, max_pods=cfg['maxPods'],generator_image_id=matches[0]['id'],
                  user_masks=setup_legacy.configured(),version={f.name:hashlib.sha256(f.read_bytes()).hexdigest()
                     for f in HERE.glob('*.py') if not f.name.startswith('test_')})
    save(out/'preflight.json',record)
    assert record['user_masks']==['0-1']*5
    (out/'attempts').mkdir(exist_ok=True)
    (pub/'receipts').mkdir(exist_ok=True)

def change(row):
    check()
    setup_legacy.idle(workers)
    assert setup_legacy.agent(A)==read(out/'setup.json')['agent'],'agent identity'
    want=row['user_mask']
    old=setup_legacy.configured()
    if old!=[want]*5:
        assert old in (['0-1']*5,['0-7']*5)
        beat('changing profile to '+want)
        assert setup_legacy.mask(want)==[want]*5
        time.sleep(2)
    effective=setup_legacy.configured()
    assert effective==[want]*5
    with (out/'profiles.jsonl').open('ab') as stream:
        stream.write(json.dumps(dict(slot=row['slot'],before=old,effective=effective,stamp=stamp())).encode()+b'\n')

def worker_call(folder,name,req):
    raw=ssh(A,'sudo -n python3 -Bu '+bin+'/f4_worker.py',json.dumps(req).encode()+b'\n',timeout=130)
    safe(raw)
    save(folder/(name+'.json'),raw)
    v=json.loads(raw)
    if not v.get('ok'):
        raise ValueError(f"{name} {v.get('reason')} {v.get('at')} {v.get('line')}")
    assert v['boot_id']==read(out/'setup.json')['node']['boot'],'worker reboot'
    return v

def invoke(folder,slot,msg,anchor):
    agent=read(out/'setup.json')['agent']
    req=dict(session=session,attempt=slot['attempt'],namespace=slot['namespace'],uid=msg['uid'],
             agent_uid=agent['uid'],cid=msg['cid'],user_mask=slot['user_mask'],observation=slot['observation'])
    save(folder/'barrier.json',dict(ready=msg,worker=stamp()))
    if req['observation']=='OFF':time.sleep(3.12)
    start=stamp()['mono_ns']+3*NS
    req.update(op='run',argv=slot['argv'].split(),not_before_ns=start)
    save(folder/'command.json',req)
    lo,hi,_=anchor
    with cf.ThreadPoolExecutor(2) as pool:
        clocks=pool.submit(clocks_legacy.sample,workers,folder,'load1',start-(lo+hi)//2+80_000_000)
        try:
            result=worker_call(folder,'invoked',req)
        finally:
            clocks.result()
            clocks_legacy.sample(workers,folder,'after')
    return result

def capture(folder,slot):
    name,ns=slot['attempt'],slot['namespace']
    anchor=clocks_legacy.sample(workers,folder,'before')[A]
    pilot=channel(PILOT,'timeout 360 python3 -Bu '+bin+'/pilot.py',timeout=170)
    ids={}
    invoked=None
    vault=AESGCM((private/'archive.key').read_bytes())
    closed=False
    try:
        with (folder/'pilot.jsonl').open('xb') as journal:
            def write(data):
                raw=json.dumps(data,separators=(',',':')).encode()
                safe(raw)
                journal.write(raw+b'\n')
                journal.flush()
            for raw in pilot.makefile('rb',65536):
                msg=unpack(raw)
                if msg['kind']!='request':
                    write(msg)
                    if msg['kind']=='created':ids[msg['name']]=msg['uid']
                    if msg['kind']=='closed':closed=True
                    if msg['kind']=='pilot_error':beat(name+' pilot-error '+str(msg['exception'])+' '+str(msg['location']))
                    continue
                op=msg['op']
                if op=='slot':val=slot
                elif op=='sign':
                    assert slot['observation']=='ON' and len(msg['items'])==1
                    assert all(v==1 and ids[n]==u and slot['names'][n]==A for n,u,v in msg['items'])
                    val=[decisions.issue(ns,n,uid,A,LAB/'scheduler.keys.json') for n,uid,v in msg['items']]
                    nonce=secrets.token_bytes(12)
                    enc=nonce+vault.encrypt(nonce,json.dumps(val).encode(),name.encode())
                    sha=hashlib.sha256(enc).hexdigest()
                    save(private/(sha+'.gcm'),enc)
                    write(dict(kind='batch',sha256=sha,items=msg['items']))
                elif op=='invoke':
                    assert list(ids.values())==[msg['uid']] and invoked is None
                    beat(name+' measuring')
                    invoked=invoke(folder,slot,msg,anchor)
                    val=True
                    beat(name+' measured')
                else:raise ValueError(op)
                pilot.sendall(json.dumps(val,separators=(',',':')).encode()+b'\n')
        assert pilot.recv_exit_status()==0 and closed and invoked is not None,'pilot interrupted'
    finally:pilot.close()
    clocks_legacy.sample(workers,folder,'close')
    assert setup_legacy.agent(A)==read(out/'setup.json')['agent'],'agent drift'
    save(folder/'collected.json',dict(stamp=stamp(),agent=setup_legacy.agent(A)))

def cleanup(folder,slot):
    ns=slot['namespace']
    requested=stamp()
    uid=read(folder/'command.json')['uid'] if (folder/'command.json').exists() else None
    clear(ns,uid)
    if not (folder/'invoked.json').exists():return
    measurement=read(folder/'invoked.json')
    if not all(k in measurement for k in ('cgroup','cgroup_path','config_map_id')):return
    request=read(folder/'command.json')
    query=dict(op='cleanup',uid=request['uid'],cid=request['cid'],
               **{k:measurement[k] for k in ('cgroup','cgroup_path','config_map_id')})
    for i in range(10):
        reply=worker_call(folder,'cleanup-'+str(i),query)
        if reply['binding_absent']:break
        time.sleep(1)
    assert reply['binding_absent'],'live cgroup remained'
    resources=confirm_lists(folder,slot,uid)
    save(folder/'cleanup.json',dict(requested=requested,checked=stamp(),resources=resources,
                                  binding_probe='cleanup-'+str(i)+'.json',namespace=ns))
    (private/ns).unlink(missing_ok=True)

def collect_lists(slot):
    ns=slot['namespace']
    resources={}
    for resource in ('pods','runtimesecuritypolicies','aiplacementdecisions','runtimeplacementevidences'):
        scope=ns if resource!='runtimeplacementevidences' else 'aiops-system'
        prefix='/api/v1' if resource=='pods' else '/apis/aiops.imperium.io/v1alpha1'
        path=f'{prefix}/namespaces/{scope}/{resource}'
        # A generic kubectl List can lose the API list resourceVersion.
        # Keep the original API metadata, even on a completely empty collection.
        response=json.loads(kub(f'get --raw {path}'))
        assert response['kind'].endswith('List') and not response['metadata'].get('continue')
        others=[v['metadata']['uid'] for v in response['items'] if resource!='runtimeplacementevidences' or
                v.get('spec',{}).get('targetRef',{}).get('namespace')==ns or v['metadata']['name'] in slot['names']]
        resources[resource]=dict(rv=response['metadata']['resourceVersion'],matches=others,path=path,
                                  kind=response['kind'],metadata=response['metadata'],items=len(response['items']))
    return resources

def confirm_lists(folder,slot,uid):
    for i in range(5):
        resources=collect_lists(slot)
        save(folder/f'cleanup-lists-{i}.json',dict(checked=stamp(),resources=resources))
        if not any(v['matches'] for v in resources.values()):return resources
        if i<4:
            time.sleep(6)
            assert uid and not kub('get namespace '+slot['namespace']+' -oname --ignore-not-found').strip()
            clear(slot['namespace'],uid)
    raise AssertionError('cleanup incomplete')

def reconcile():
    for d in sorted((pub/'sessions').glob('*/attempts/*')):
        if (d/'release.json').exists() or (d/'recovered.json').exists():continue
        slot=read(d/'slot.json')
        ns=slot['namespace']
        rdir=pub/'receipts'/d.name
        receipt=read(rdir/'receipt.json')
        result=read(d/'result.json')
        exclusion=read(rdir/'exclusion.json')
        assert d.parent.parent.name < session and result['status']=='invalid'
        assert exclusion['classification']=='technical' and exclusion['reason']==result['reason']
        assert 'cleanup incomplete' in result['reason'] and re.fullmatch('run-rgs-f4-[a-f0-9]{12}',ns)
        assert slot['attempt']==d.name==receipt['attempt']==result['attempt']==exclusion['attempt']
        assert d.name.endswith(ns[-12:]) and slot['names']=={ns[4:]+'-000':A}
        assert not kub('get namespace '+ns+' -oname --ignore-not-found').strip()
        with tempfile.TemporaryDirectory() as work:
            raw=Path(work)/'raw'
            raw.mkdir()
            export(d,raw)
            assert slot==read(raw/'slot.json') and read(raw/'command.json')['uid']==receipt['uid']
            assert receipt['uid'] and read(raw/'cleanup-0.json')['binding_absent']
        beat('rechecking excluded attempt '+d.name)
        proof=out/('recheck-'+d.name)
        proof.mkdir()
        resources=confirm_lists(proof,slot,receipt['uid'])
        assert all(r['rv'] for r in resources.values())
        save(d/'recovered.json',dict(namespace=ns,attempt=d.name,uid=receipt['uid'],session=session,
                                     verified_absent=True,original_release_unobserved=True,utc=time.time(),
                                     resources=resources))


import f4_record,replay_decisions,tempfile
from f4_assemble import assemble
from f4_metrics import validate
from f4_qualification import qualify
from replay import export

def commit_receipt(attempt,data):
    rdir=pub/'receipts'/attempt
    rdir.mkdir(exist_ok=False)
    for k,b in data.items():
        safe(b)
        if k!='receipt.json':save(rdir/k,b)
    save(rdir/'receipt.json',data['receipt.json'])

def attempt(row,pilot=False,parent=None):
    change(row)
    if row['observation']=='ON':
        retire.prepare(pub,private,out,row['slot'],1)
    prefix=secrets.token_hex(6)
    tag='rgs-f4-'+prefix
    ns='run-'+tag
    name=('pilot-' if pilot else 'slot-')+row['slot']+'-'+prefix
    beat(name+' setup')
    d=out/'attempts'/name
    d.mkdir()
    folder=private/('data-'+name)
    folder.mkdir()
    slot=dict(**row,names={tag+'-000':A},namespace=ns,image=decisions.IMAGE,attempt=name,pilot=pilot,
              series='F4',mode='audit',pods=1,converge_timeout_s=90,post_wait_s=35 if row['observation']=='ON' else 0,
              kind='pilot' if pilot else 'retry' if parent else 'formal',retry_of=parent)
    save(d/'slot.json',slot)
    save(folder/'slot.json',slot)
    result=dict(slot=slot['slot'],attempt=name,pilot=pilot,status='invalid')
    clean=False
    try:
        try:
            save(folder/'api-before.json',node_view(name,True))
            (private/ns).touch()
            kub('create -f -',json.dumps(dict(kind='Namespace',apiVersion='v1',metadata=dict(name=ns,labels={'f4-owner':session}))).encode())
            capture(folder,slot)
        finally:
            try:
                cleanup(folder,slot)
                clean=True
            finally:
                archive(folder,d)
        with tempfile.TemporaryDirectory() as work:
            fresh=Path(work)/'raw'
            fresh.mkdir()
            export(d,fresh)
            files,receipt,diag=f4_record.normalize(fresh,read(out/'setup.json'),slot)
            checked=f4_record.put(Path(work)/'attempt',files,receipt)
            values=validate(files['stdout.json'],row['concurrency'],row['attempts_per_worker'])
        result.update(status='ok',qualification=checked,metrics=values,uid=receipt['uid'])
        save(d/'result.json',result)
        signed=replay_decisions.inspect(d,private)
        assert signed['verified_decisions']==signed['accepted']==int(row['observation']=='ON')
        save(d/'issuer.json',signed)
        save(d/'checks.json',diag)
        save(d/'release.json',dict(namespace=ns,verified_absent=True,utc=time.time()))
        commit_receipt(name,{**files,'receipt.json':f4_record.encode(receipt)})
        beat(name+' closed '+str(values['completed'])+'/'+str(values['attempts']))
        return name
    except Exception as exc:
        traceback.print_exc()
        frame=traceback.extract_tb(exc.__traceback__)[-1]
        why=f'{type(exc).__name__} in {frame.name} L{frame.lineno}'
        if isinstance(exc, (ValueError,AssertionError)) and re.fullmatch(r'[A-Za-z0-9 ._/-]{1,144}',str(exc)):
            why+=' '+str(exc)
        result.update(status='invalid',reason=why)
        save(d/'result.json',result)
        if clean:save(d/'release.json',dict(namespace=ns,verified_absent=True,utc=time.time()))
        journal=folder/'pilot.jsonl'
        uid=next((x['uid'] for x in f4_record.rows(journal) if x['kind']=='created'),None) if journal.exists() else None
        failure=dict(slot=slot['slot'],attempt=name,classification='technical',reason=why)
        exclusion=dict(schema='f4-v1',slot=row['slot'],attempt=name,uid=uid,kind=slot['kind'],retry_of=parent,sha256={})
        if not (pub/'receipts'/name).exists():
            commit_receipt(name,{'receipt.json':f4_record.encode(exclusion),'exclusion.json':f4_record.encode(failure)})
        beat(name+' held '+why)
        raise

def calibration():
    cells=f4_plan.roster()
    selected=[next(r for r in cells if r['user_cpus']==n and r['observation']==state and r['concurrency']==1)
              for n in (2,8) for state in ('ON','OFF')]
    pilots=[]
    for row in selected:
        pilots.append(attempt(row,True))
    save(out/'calibrated.json',dict(attempts=pilots,utc=time.time()))
    beat('calibrated')
    deadline=time.monotonic()+480
    while not (private/'pilot-reviewed').exists():
        if time.monotonic()>deadline:raise TimeoutError('calibration review')
        time.sleep(2)

def remaining():
    ledger,index,missing=assemble(pub/'receipts')
    assert set(missing)=={r['slot'] for r in f4_plan.roster()[len(index):]},'out-of-order slot'
    for row in f4_plan.roster():
        if row['slot'] not in missing:continue
        if time.time()+900>lease['start_cutoff']:
            beat('segment boundary')
            break
        parent=None
        records=[read(f) for f in (pub/'receipts').glob('*/receipt.json')]
        replaced={r['retry_of']['attempt'] for r in records if r['retry_of']}
        for event in records:
            if event['slot']!=row['slot'] or event['kind']=='pilot' or event['attempt'] in replaced:continue
            failure=read(pub/'receipts'/event['attempt']/'exclusion.json')
            assert parent is None
            parent=dict(slot=event['slot'],attempt=event['attempt'],uid=event['uid'],kind=event['kind'],
                        status='technical_failure',reason=failure['reason'])
        attempt(row,False,parent)
    beat('segment finished')

try:
    if action=='collect':
        stage()
        reconcile()
        calibration()
        remaining()
    elif action=='restore':restore()
    elif action=='resume':
        check()
        assert setup_legacy.agent(A)==read(out/'setup.json')['agent']
        assert not list(private.glob('run-rgs-f4-*')),'close interrupted namespace first'
        remaining()
    else:raise ValueError(action)
except Exception as exc:
    save(out/'hold.json',dict(action=action,utc=time.time(),reason=type(exc).__name__,step=traceback.extract_tb(exc.__traceback__)[-1].name))
    raise
finally:close()

