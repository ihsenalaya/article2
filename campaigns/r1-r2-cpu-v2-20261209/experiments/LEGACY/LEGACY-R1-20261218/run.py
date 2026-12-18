"""Controller for an exclusive LEGACY segment. Launch through power.py only."""
import os,sys,time,json,threading,traceback,hashlib,tarfile,shutil,base64,zlib,secrets,re,gzip
import concurrent.futures as cf
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from transport import *
import setup_legacy,clocks_legacy,decisions,plan,retire
if not __debug__:raise RuntimeError('checks required')
action,session=sys.argv[1:]
assert re.fullmatch(r'\d{8}T\d{6}Z-(solo|split)',session)
private=Path(os.environ['LEGACY_PRIVATE'])
pub=Path(os.environ['LEGACY_PUB'])
followup=pub.name=='followup'
if followup:
    assert pub.parent.name=='LEGACY-R1-20261218'
out=pub/'sessions'/session
lease=json.loads((private/'lease.json').read_bytes())
workers=[A];assert session.endswith('-solo')
assert set(lease['roles'])==set([CP,PILOT,*workers])
nsdir='/var/tmp/rg-legacy'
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
    for script in ('worker.py','profile_read.py'):send(A,HERE/script,bin+'/'+script)
    clocks_legacy.install(workers)
    save(out/'clock-check.json',clocks_legacy.sample(workers,out,'admission'))
    beat('check baseline and install audit profile')
    save(private/'archive.key',secrets.token_bytes(32))
    setup_legacy.setup(private,out,session)
    beat('setup ready')

def clear(ns):
    assert re.fullmatch('run-rgs-lg-[a-f0-9]{12}',ns)
    obj=kub(f'get namespace {ns} -ojson --ignore-not-found')
    if obj:
        assert json.loads(obj)['metadata']['labels']['legacy-owner']==session
        kub('delete namespace '+ns+' --wait=true --timeout=150s',timeout=170)
    time.sleep(2.2)
    for i in range(60):
        ev=json.loads(kub('get runtimeplacementevidences -n aiops-system -o json'))['items']
        remnants=[v for v in ev if v.get('spec',{}).get('targetRef',{}).get('namespace')==ns]
        if remnants:
            names=[v['metadata']['name'] for v in remnants]
            assert all(re.fullmatch(ns[4:]+'-[0-9]{3}',n) and v['spec']['policyRef']==v['spec']['targetRef']=={'name':n,'namespace':ns} for n,v in zip(names,remnants))
            raw=json.dumps(remnants,separators=(',',':')).encode()
            safe(raw)
            save(out/(ns+'-'+str(i)+'.json.gz'),gzip.compress(raw))
            kub('-n aiops-system delete runtimeplacementevidences '+' '.join(names)+' --wait=true --timeout=150s',timeout=200)
        if not remnants and not kub('get runtimesecuritypolicies -A -oname').strip():return
        time.sleep(1)
    raise RuntimeError('residual resources')
def restore():
    beat('restoration')
    errors=[]
    for f in private.glob('run-rgs-lg-*'):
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

def capture(folder,slot):
    name,ns=slot['attempt'],slot['namespace']
    stop_path=nsdir+'/stop-'+name
    marker=threading.Event()
    pool=cf.ThreadPoolExecutor(4)
    stopped=threading.Event()
    pilot=None
    def watch():
        seq=read(private/'seq.json')
        c=channel(A,setup_legacy.WORK+f'watch {session} {name} {ns} {seq} {stop_path}',timeout=70)
        try:
            records=[]
            with (folder/'worker.jsonl').open('xb') as f:
                for line in c.makefile('rb',262144):
                    safe(line)
                    f.write(line);f.flush()
                    x=json.loads(line)
                    if x['kind']=='ready':
                        records.append(x)
                        marker.set()
                    if x['kind']=='closed':
                        save(private/'seq.json',x['next_seq'])
                        records.append(x)
                    if x['kind']=='error':raise RuntimeError('worker '+str(x['reason'])[:110])
            assert c.recv_exit_status()==0 and len(records)==2,'worker incomplete'
            return records
        finally:c.close()
    def clock(label):
        readings=clocks_legacy.sample(workers,folder,label)
        lo,hi,_=readings[A]
        assert hi-lo<=50000000
    def during():
        i=1
        while not stopped.is_set():
            clock('load'+str(i));i+=1
            if stopped.wait(14):break
    def hold(uids):
        ready=next(json.loads(l) for l in (folder/'worker.jsonl').read_bytes().splitlines() if b'"kind":"ready"' in l)
        req=dict(uids=uids,trial_start_ns=ready['window_ns'][0])
        b=ssh(A,setup_legacy.WORK+f'hold {session} {name} {ns}',(json.dumps(req)+'\n').encode(),timeout=100)
        safe(b);save(folder/'hold.jsonl',b)
        row=json.loads(b.splitlines()[-1])
        assert row['kind']=='held'
        beat(name+' held '+str(row['confirmed']))
    seq=read(private/'seq.json')
    clock('before')
    worker=pool.submit(watch)
    clockjob=holdjob=None
    try:
        until=time.monotonic()+65
        while not marker.wait(.15):
            if worker.done():worker.result();raise ValueError('worker stopped')
            assert time.monotonic()<until,'worker startup'
        pilot=channel(PILOT,'timeout 660 python3 -Bu '+bin+'/pilot.py',timeout=120)
        closed=False
        uids={}
        vault=AESGCM((private/'archive.key').read_bytes())
        last_beat=0
        with (folder/'pilot.jsonl').open('xb') as journal:
            def write(data):
                raw=json.dumps(data,separators=(',',':')).encode()
                safe(raw)
                journal.write(raw+b'\n');journal.flush()
            for raw in pilot.makefile('rb',65536):
                msg=unpack(raw)
                if worker.done():worker.result();raise ValueError('early worker close')
                if msg['kind']!='request':
                    write(msg)
                    if msg['kind']=='created':uids[msg['name']]=msg['uid']
                    if msg['kind']=='closed':closed=True
                    if msg['kind']=='origin':
                        beat(name+' creating')
                        clockjob=pool.submit(during)
                    if msg['kind']=='waiting' and time.monotonic()-last_beat>15:
                        last_beat=time.monotonic()
                        beat(name+' pending '+str(msg['count']))
                    if msg['kind']=='freeze':
                        beat(name+' active '+str(sum(r['outcome']=='active' for r in msg['rows'])))
                    continue
                op=msg['op']
                val=True
                if op=='slot':val=slot
                elif op=='sign':
                    assert all(v==1 and uids[n]==u and slot['names'][n]==A for n,u,v in msg['items'])
                    val=[decisions.issue(ns,n,uid,A,LAB/'scheduler.keys.json') for n,uid,v in msg['items']]
                    nonce=secrets.token_bytes(12)
                    enc=nonce+vault.encrypt(nonce,json.dumps(val).encode(),name.encode())
                    sha=hashlib.sha256(enc).hexdigest()
                    save(private/(sha+'.gcm'),enc)
                    write(dict(kind='batch',sha256=sha,items=msg['items']))
                elif op=='freeze':
                    assert set(uids.values())==set(msg['uids']) and len(uids)==slot['pods'] and slot['series']=='E4'
                    assert holdjob is None
                    def follow(ids):
                        try:
                            hold(ids)
                            pilot.sendall(b'true\n')
                        except Exception:
                            pilot.sendall(b'false\n')
                            raise
                    holdjob=pool.submit(follow,msg['uids'])
                    continue
                else:raise ValueError(op)
                pilot.sendall(json.dumps(val,separators=(',',':')).encode()+b'\n')
        if holdjob:holdjob.result()
        assert pilot.recv_exit_status()==0 and closed,'pilot interrupted'
    finally:
        if pilot:pilot.close()
        stopped.set()
        try:
            ssh(A,'touch '+stop_path)
            worker.result(timeout=65)
            if clockjob:clockjob.result()
        finally:pool.shutdown(wait=True)
    clock('after')
    save(folder/'api-after.json',node_view(name))

def attempt(row,pilot):
    check()
    setup_legacy.idle(workers)
    assert setup_legacy.agent(A)==read(out/'setup.json')['agent'],'agent identity'
    # A full ledger is an admission constraint. Wait for normal expiry
    # between deployments, without touching live entries or a trial clock.
    while True:
        try:
            retire.prepare(pub.parent if followup else pub,private,out,row['slot'],row['pods'])
            break
        except ValueError as exc:
            if str(exc)!='not enough space for new decisions':raise
            check()
            if time.time()+930>lease['start_cutoff']:raise
            beat(row['slot']+' awaiting expired lab records')
            time.sleep(30)
            setup_legacy.idle(workers)
            assert setup_legacy.agent(A)==read(out/'setup.json')['agent']
    prefix=secrets.token_hex(6)
    tag='rgs-lg-'+prefix
    ns='run-'+tag
    name=('pilot-' if pilot else 'slot-')+row['slot']+'-'+prefix
    beat(name+' setup')
    d=out/name;d.mkdir()
    folder=private/('data-'+name);folder.mkdir()
    names={f'{tag}-{i:03d}':A for i in range(row['pods'])}
    slot=dict(**row,names=names,namespace=ns,image=decisions.IMAGE,attempt=name,pilot=pilot)
    save(d/'slot.json',slot)
    save(folder/'slot.json',slot)
    result=dict(slot=slot['slot'],attempt=name,pilot=pilot,status='invalid')
    try:
        save(folder/'api-before.json',node_view(name,True))
        (private/ns).touch()
        kub('create -f -',json.dumps(dict(kind='Namespace',apiVersion='v1',metadata=dict(name=ns,labels={'legacy-owner':session}))).encode())
        capture(folder,slot)
        assert setup_legacy.agent(A)==read(out/'setup.json')['agent']
        import assess
        values=assess.inspect_trial(folder)
        result.update(status='ok',metrics=values)
    except Exception as exc:
        result.update(reason=type(exc).__name__+' during '+str(traceback.extract_tb(exc.__traceback__)[-1].name))
        traceback.print_exc()
    finally:
        archive(folder,d)
        save(d/'result.json',result)
        clear(ns)
        (private/ns).unlink(missing_ok=True)
        save(d/'release.json',dict(namespace=ns,verified_absent=True,utc=time.time()))
    if result['status']!='ok':raise RuntimeError('technical hold '+name)
    import assess
    assess.receipt(d,private,pub/'checkpoints'/'verified')
    beat(name+' closed')

def remaining():
    import assess
    done=assess.complete(pub)
    if followup:
        assert assess.complete(pub.parent)=={r['slot'] for r in plan.plan()}
        assert done.issubset({plan.extra()['slot']})
    for row in ([plan.extra()] if followup else plan.plan()):
        if row['slot'] in done:continue
        if time.time()+900>lease['start_cutoff']:
            beat('segment boundary');break
        attempt(row,False)
    beat('segment finished')

def calibration():
    r=next(r for r in plan.plan() if r['series']=='E4')
    r.update(pods=4,concurrency=4,converge_timeout_s=90)
    attempt(r,True)
    beat('calibrated')
    deadline=time.monotonic()+480
    while not (private/'pilot-reviewed').exists():
        if time.monotonic()>deadline:raise TimeoutError('calibration review')
        time.sleep(2)

try:
    if action=='collect':
        stage()
        calibration()
        remaining()
    elif action=='restore':restore()
    elif action=='resume':
        check()
        assert setup_legacy.agent(A)==read(out/'setup.json')['agent']
        assert not list(private.glob('run-rgs-lg-*')),'close interrupted namespace first'
        remaining()
    else:raise ValueError(action)
except Exception as exc:
    save(out/'hold.json',dict(action=action,utc=time.time(),reason=type(exc).__name__,step=traceback.extract_tb(exc.__traceback__)[-1].name))
    raise
finally:close()

