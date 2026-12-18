"""Controller for an exclusive E9 segment. Launch through power.py only."""
import os,sys,time,json,threading,traceback,hashlib,tarfile,shutil,base64,zlib,secrets,re,gzip
import concurrent.futures as cf
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from transport import *
import setup_e9,clocks_e9,decisions,evidence,summary,roster
if not __debug__:raise RuntimeError('checks required')
action,session=sys.argv[1:]
assert re.fullmatch(r'\d{8}T\d{6}Z-(solo|split)',session)
private=Path(os.environ['E9_PRIVATE'])
pub=Path(os.environ['E9_PUB'])
out=pub/'sessions'/session
lease=json.loads((private/'lease.json').read_bytes())
workers=[A,B] if session.endswith('split') else [A]
assert set(lease['roles'])==set([CP,PILOT,*workers])
nsdir='/var/tmp/rg-e9'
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
    assert hashlib.sha256((BUILD/'generator-v2').read_bytes()).hexdigest()=='c503a16bc7a04a9fbd8741d2ba8cfa06427c19587a5f10b08c3ab47d02dafa54'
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
             generator_sha256=hashlib.sha256((BUILD/'generator-v2').read_bytes()).hexdigest(),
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
    for w in workers:
        send(w,BUILD/'generator-v2',bin+'/generator')
        for f in ('worker_load.py','worker_stats.py'):send(w,HERE/'workload'/f,bin+'/'+f)
    clocks_e9.install(workers)
    save(out/'clock-check.json',clocks_e9.sample(workers,out,'admission'))
    beat('installing measured configuration')
    (private/'instrument').touch()
    setup_e9.setup(workers,private,out)
    for w in workers:
        probe=json.loads(ssh(w,f'sudo -n python3 -B {bin}/worker_stats.py --probe'))
        save(out/(w+'-probe.json'),probe)
        assert not probe['errors'] and probe['n_cpu']==8, 'sensor check'
    beat('setup ready')

def clear(ns):
    assert re.fullmatch('run-rgs-e9-[a-f0-9]{12}',ns)
    obj=kub(f'get namespace {ns} -ojson --ignore-not-found')
    if obj:
        assert json.loads(obj)['metadata']['labels']['e9-owner']==session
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
    for f in private.glob('run-rgs-e9-*'):
        try:clear(f.name);f.unlink()
        except Exception as e:errors.append(str(e))
    if (private/'instrument').exists():
        try:setup_e9.restore(workers,private,out)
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
    assert folder.parent==private and folder.name.startswith('data-')
    shutil.rmtree(folder)

def prepare_node(node,items):
    assert all(re.fullmatch('rgs-e9-[0-9a-f]{12}-[0-9]{3}',p['name']) for p in items)
    paths=' '.join(nsdir+'/run/'+item['name'] for item in items)
    ssh(node,'sudo -n install -o 65532 -g 65532 -m 755 -d '+paths)

def sandbox_ready(node,ns,pairs):
    """Wait for CRI sandbox readiness before the initial decision, never during load."""
    script="""import json,subprocess,sys,time
ns,pairs=json.load(sys.stdin)
deadline=time.monotonic()+26
while time.monotonic()<deadline:
    data=json.loads(subprocess.check_output(
        ['crictl','--runtime-endpoint','unix:///run/containerd/containerd.sock','pods','-o','json'],timeout=5))
    current={x['metadata']['name']:dict(uid=x['metadata']['uid'],id=x['id'],state=x['state'])
        for x in data['items'] if x['metadata']['namespace']==ns and x['metadata']['name'] in pairs
        and x['state']=='SANDBOX_READY' and x['metadata']['uid']==pairs[x['metadata']['name']]}
    if len(current)==len(pairs):
        print(json.dumps(dict(sandboxes=current,worker_mono_ns=time.monotonic_ns())))
        break
    time.sleep(.15)
else:raise TimeoutError('sandbox readiness')
"""
    data=ssh(node,'sudo -n python3 -B -c '+shlex.quote(script),json.dumps([ns,pairs]).encode(),timeout=38)
    observed=json.loads(data)
    assert {k:v['uid'] for k,v in observed['sandboxes'].items() if v['state']=='SANDBOX_READY'}==pairs
    return dict(kind='sandbox',node=node,**observed)

def load(node,command,plan):
    raw=ssh(node,f'sudo -n python3 -B {bin}/worker_load.py {command} | gzip -1',json.dumps(plan).encode(),timeout=100)
    return json.loads(gzip.decompress(raw))
def attempt(row,pilot):
    check()
    import retire
    retire.prepare(pub,private,out,row['slot'],row['pods'])
    prefix=secrets.token_hex(6)
    tag='rgs-e9-'+prefix
    ns='run-'+tag
    name=('pilot-' if pilot else 'slot-')+row['slot']+'-'+prefix
    beat(name+' setup')
    d=out/name;d.mkdir()
    folder=private/('data-'+name);folder.mkdir()
    names={f'{tag}-{i:03d}':workers[i%len(workers)] for i in range(row['pods'])}
    slot=dict(**row,names=names,namespace=ns,image=decisions.IMAGE,attempt=name,pilot=pilot)
    save(d/'slot.json',slot)
    save(folder/'slot.json',slot)
    targets={n:[dict(index=i,name=x) for i,x in enumerate(names) if names[x]==n] for n in workers}
    metrics={}
    result=dict(slot=row['slot'],attempt=name,pilot=pilot,status='invalid',metrics=metrics)
    ch=None
    stop=threading.Event()
    mx=threading.Lock()
    pool=cf.ThreadPoolExecutor(6)
    stats=[]
    uids={}
    clock_task=None
    closed=False
    def request(n):
        return dict(namespace=ns,pods=[dict(p,uid=uids.get(p['name'])) for p in targets[n]])
    def collect(n):
        k=n[-1]
        js=load(n,'collect',request(n))
        save(folder/(k+'-load.json'),js)
        if not (folder/(k+'-plan.json')).exists():return
        data=gzip.decompress(ssh(n,'sudo -n gzip -1c '+nsdir+'/'+tag+'.jsonl'))
        save(folder/(k+'-stats.jsonl'),data)
        import cycles_e9
        logs=cycles_e9.cycles(n,json.loads((out/'setup.json').read_bytes())['agents'][n]['uid'])
        save(folder/(k+'-cycles.jsonl'),logs)
    try:
        for w in workers:prepare_node(w,targets[w])
        (private/ns).touch()
        kub('create -f -',json.dumps(dict(kind='Namespace',apiVersion='v1',metadata=dict(name=ns,labels={'e9-owner':session}))).encode())
        vault=AESGCM((private/'archive.key').read_bytes())
        with (folder/'pilot.jsonl').open('xb') as journal:
            def write(data):
                raw=json.dumps(data,separators=(',',':')).encode()
                safe(raw)
                with mx:journal.write(raw+b'\n');journal.flush()
            def clocks(label):
                spans=clocks_e9.sample(workers,folder,label)
                for n,(lo,hi,t) in spans.items():write(dict(kind='offset',mono_ns=t,node=n,lo_ns=lo,hi_ns=hi,label=label))
                return spans
            def during():
                i=0
                while not stop.wait(36):
                    i+=1
                    clocks('during'+str(i))
                    beat(name+' sample '+str(i))
            def sampler(n,plan):
                cmd=f"sudo -n python3 -B {bin}/worker_stats.py --start-ns {plan['start_ns']} --warmup-s {plan['warmup_s']} --duration-s {plan['duration_s']} --tail-s {plan['tail_s']} --output {nsdir}/{tag}.jsonl"
                data=ssh(n,cmd,timeout=plan['duration_s']+plan['warmup_s']+80)
                save(folder/(n[-1]+'-summary.json'),json.loads(data))
            clocks('before')
            ch=channel(PILOT,'timeout 1060 python3 -Bu '+bin+'/pilot.py',timeout=460)
            stream=ch.makefile('rb',65536)
            for raw in stream:
                msg=unpack(raw)
                if msg['kind']!='request':
                    write(msg)
                    if msg['kind']=='created':uids[msg['name']]=msg['uid']
                    if msg['kind']=='closed':closed=True
                    if msg['kind']=='waiting' and not int(time.time())%10:beat(name+' pending '+str(msg['count']))
                    continue
                op=msg['op']
                val=True
                if op=='slot':val=slot
                elif op=='sign':
                    if msg['items'][0][2]==1:
                        assert all(v==1 and uids[n]==u for n,u,v in msg['items'])
                        batches={w:{n:u for n,u,v in msg['items'] if names[n]==w} for w in workers}
                        for receipt in multi(lambda w:sandbox_ready(w,ns,batches[w]),[w for w in workers if batches[w]]):
                            write(receipt)
                    val=[decisions.issue(ns,n,uid,names[n],v,row['rules'],LAB/'scheduler.keys.json') for n,uid,v in msg['items']]
                    nonce=secrets.token_bytes(12)
                    enc=nonce+vault.encrypt(nonce,json.dumps(val).encode(),name.encode())
                    sha=hashlib.sha256(enc).hexdigest()
                    save(private/(sha+'.gcm'),enc)
                    write(dict(kind='batch',sha256=sha,items=msg['items']))
                elif op=='ready':
                    for w in workers:
                        for i in range(20):
                            if load(w,'ready',dict(pods=targets[w]))['ok']:break
                            time.sleep(.5)
                        else:raise ValueError('generator handshake')
                    spans=clocks('ready')
                elif op=='arm':
                    for w in workers:
                        lo,hi,_=spans[w]
                        assert hi-lo<=50000000
                        plan=dict(start_ns=msg['start_ns']+(lo+hi)//2,population=len(names),rate=row['rate'],pods=targets[w],
                                  warmup_s=row['warmup_s'],duration_s=row['duration_s'],tail_s=5)
                        save(folder/(w[-1]+'-plan.json'),plan)
                        stats.append(pool.submit(sampler,w,plan))
                        assert load(w,'prepare',plan)['ok']
                    beat(name+' armed')
                    clock_task=pool.submit(during)
                else:raise ValueError(op)
                ch.sendall(json.dumps(val,separators=(',',':')).encode()+b'\n')
            stop.set()
            if clock_task:clock_task.result()
            err=ch.makefile_stderr('rb').read()
            if err:
                save(private/(name+'.stderr'),err)
                safe(err)
                save(folder/'pilot.stderr',err)
            assert ch.recv_exit_status()==0 and closed,'pilot interrupted'
            clocks('after')
        for f in stats:f.result()
        multi(collect,workers)
        values,active=summary.resources(folder,[w[-1] for w in workers],row['duration_s'])
        metrics.update(values)
        values,signed=evidence.assess(folder,active)
        metrics.update(values)
        save(folder/'metrics.json',metrics)
        beat(name+' metrics '+str([metrics[k] for k in ('active_pods','signed_pods','verified_reports','policy_mismatch_rows','missing_verdicts','updates_applied','dropped')]))
        assert not metrics['policy_mismatch_rows'] and not metrics['missing_verdicts'] and not metrics['unbracketed_window_events'],'association audit'
        assert metrics['updates_attempted']==metrics['updates_expected'],'update count'
        assert metrics['workers_with_cycle_brackets']==len(workers),'incomplete cycle export'
        if pilot:assert len(signed)==len(names) and metrics['positive_reports']>=len(names),'calibration failed'
        result['status']='ok'
    except Exception as exc:
        traceback.print_exc()
        result['reason']=type(exc).__name__+' during '+str(traceback.extract_tb(exc.__traceback__)[-1].name)
    finally:
        stop.set()
        if ch:ch.close()
        pool.shutdown(wait=True)
        for w in workers:
            if not (folder/(w[-1]+'-load.json')).exists():
                try:collect(w)
                except Exception:traceback.print_exc()
        archive(folder,d)
        save(d/'result.json',result)
        for w in workers:load(w,'stop',dict(pods=targets[w]))
        clear(ns)
        (private/ns).unlink()
        save(d/'release.json',dict(namespace=ns,verified_absent=True,utc=time.time()))
    if result['status']!='ok':raise RuntimeError('technical hold '+name)
    beat(name+' closed')

def complete():
    ids=set()
    for path in (pub/'sessions').glob('*/*/result.json'):
        result=json.loads(path.read_bytes())
        if result['status']=='ok' and not result['pilot']:
            assert result['slot'] not in ids and (path.parent/'release.json').exists()
            ids.add(result['slot'])
    return ids

def recover_interrupted():
    """Reclaim only our calibrated session. Preserve and exclude the incomplete attempt."""
    check()
    beat('verifying interrupted reservation')
    setup=json.loads((out/'setup.json').read_bytes())
    pre=json.loads((out/'preflight.json').read_bytes())
    for row in pre['hosts']:
        assert online(row[0])[:5]==row[:5],'boot, kernel or time synchronization changed'
    for h in [PILOT,*workers]:
        assert ssh(h,f'cat {nsdir}/owner').decode().strip()==session
    for w in workers:
        assert setup_e9.agent(w)==setup['agents'][w]
        assert ssh(w,f'sha256sum {bin}/generator').decode().split()[0]==pre['generator_sha256']
    assert (private/'archive.key').is_file() and (private/'pilot-reviewed').exists()
    [folder]=private.glob('data-slot-*')
    slot=json.loads((folder/'slot.json').read_bytes())
    name=slot['attempt']
    ns=slot['namespace']
    assert folder.name=='data-'+name and re.fullmatch('slot-[a-zA-Z0-9]+-[0-9]+-[0-9a-f]{12}',name)
    assert ns=='run-rgs-e9-'+name[-12:] and (private/ns).is_file()
    d=out/name
    assert not (d/'result.json').exists() and json.loads((d/'slot.json').read_bytes())==slot
    for w in workers:
        for suffix in ('-load.json','-stats.jsonl','-cycles.jsonl'):
            assert (folder/(w[-1]+suffix)).stat().st_size>0
    assert not any(json.loads(line)['kind']=='closed' for line in (folder/'pilot.jsonl').read_bytes().splitlines())
    archive(folder,d)
    save(d/'result.json',dict(slot=slot['slot'],attempt=name,pilot=False,status='invalid',
        reason='workstation restart before clock and pilot closure',finished=False,metrics={}))
    for w in workers:
        targets=[dict(index=i,name=n) for i,(n,host) in enumerate(slot['names'].items()) if host==w]
        load(w,'stop',dict(pods=targets))
    clear(ns)
    (private/ns).unlink()
    save(d/'release.json',dict(namespace=ns,verified_absent=True,utc=time.time()))
    setup_e9.idle(workers)
    save(out/'resume-clock-check.json',clocks_e9.sample(workers,out,'resume-'+name[-12:]))
    beat(name+' interrupted, archived and removed')
    return slot['maxpods']

def collect_segment():
    rows=[r for r in roster.roster() if (r['placement']=='AB')==(B in workers) and r['slot'] not in complete()]
    assert rows
    (private/'archive.key').write_bytes(AESGCM.generate_key(256))
    stage()
    limit=rows[0]['maxpods']
    setup_e9.limit(workers,limit,private,out)
    pilot=dict(slot='cal',condition='cal',repeat=0,pods=4,maxpods=limit,placement=rows[0]['placement'],
               updates=.2,rate=10000,rules=10,warmup_s=60,duration_s=55)
    attempt(pilot,True)
    check()
    beat('calibrated')
    # Wait for the independent review of the excluded pilot before collecting formal data.
    deadline=time.monotonic()+360
    while not (private/'pilot-reviewed').exists():
        if time.monotonic()>deadline:raise TimeoutError('calibration review')
        time.sleep(2)
    remaining(rows,limit)

def remaining(rows,limit):
    for row in rows:
        if time.time()+1050>lease['start_cutoff']:
            beat('segment boundary')
            break
        if limit!=row['maxpods']:
            setup_e9.limit(workers,row['maxpods'],private,out)
            limit=row['maxpods']
        for w in workers:
            assert setup_e9.node(w,limit)
            assert setup_e9.agent(w)['uid']==json.loads((out/'setup.json').read_bytes())['agents'][w]['uid']
            assert setup_e9.wait(lambda:setup_e9.hooks(w,True),'empty tables between trials',45)
        attempt(row,False)
    beat('segment finished')

try:
    if action=='collect':collect_segment()
    elif action=='resume':
        limit=recover_interrupted()
        done=complete()
        remaining([r for r in roster.roster() if (r['placement']=='AB')==(B in workers)
                   and r['slot'] not in done],limit)
    elif action=='restore':restore()
    else:raise ValueError('action')
except Exception as exc:
    save(out/'hold.json',dict(action=action,utc=time.time(),reason=type(exc).__name__,step=traceback.extract_tb(exc.__traceback__)[-1].name))
    raise
finally:
    close()
