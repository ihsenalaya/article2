"""Only invoke through the supervisor. Keep private connection data outside the export."""
import concurrent.futures as cf
import secrets,shlex,json,time,traceback,re,shutil,os,sys,tarfile,hashlib
from pathlib import Path
from transport import A,B,CP,PILOT,LAB,HERE,ssh,kub,send,close
import clocks_legacy,plan,timing,verify
from verify import need,get,sha,digest
mode,session=sys.argv[1:]
need(re.fullmatch(r'\d{8}T\d{6}Z-solo',session),'session')
private=Path(os.environ['F1_PRIVATE'])
pub=Path(os.environ['F1_PUB'])
out=pub/'sessions'/session
build=Path(os.environ['F1_BUILD'])/'out'
lease=get(private/'lease.json')
need(lease['experiment']=='F1' and set(lease['roles'])=={PILOT,CP,A},'lease')
base='/var/tmp/rg-f1'
node='sudo -n python3 -IB '+base+'/bin/node.py '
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
    need(time.time()+270<lease['start_cutoff'],'insufficient lease')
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
def snapshot():
    return json.loads(ssh(A,node+'state'))
def baseline():
    s=snapshot()
    if set(s['hooks'])!={'lsm_exec','lsm_file_open','lsm_connect'}:return
    need(s['cpu']==list(range(8)) and s['online']=='0-7' and s['stats_sysctl']=='0' and
          not s['groups'] and not s['f1_programs'],'nonempty lab')
    return s
def ready(hosts):
    # A kubelet may publish the new node boot before it refreshes the
    # DaemonSet's running container ID. Require two fully populated reads.
    initial=baseline()
    if not initial:return
    first=inspect_cluster(hosts)
    if not first:return
    time.sleep(3)
    second=inspect_cluster(hosts)
    final=baseline()
    if first==second and initial==final:return second,final
    beat('waiting for stable enrollment')
def stage():
    check()
    pins=verify.builds()['sha256']
    for f in verify.TAGS:need(digest(build/f)==pins[f],'local build')
    beat('waiting for SSH, private clocks and the idle baseline')
    with cf.ThreadPoolExecutor(3) as pool:
        hosts={v['node']:v for v in pool.map(online,[PILOT,A,CP])}
    save(out/'hosts.json',hosts)
    (private/'staging').touch()
    for h in [PILOT,A]:
        start=('sudo -n ' if h==A else '')
        create='mkdir -m755 '+base+' && echo '+session+' > '+base+'/owner && mkdir -m755 '+base+'/bin && mkdir -m700 '+base+'/data'
        ssh(h,start+'sh -ec '+shlex.quote(create))
        (private/(h+'.dir')).touch()
    beat('installing the pinned workload and clock probes')
    for f in ['observer','generator']:send(A,build/(f+'-bin'),base+'/bin/'+f,True)
    send(A,HERE/'node.py',base+'/bin/node.py',True)
    for h in [PILOT,A]:
        for f in ('probe_private_clocks.py','replay_private_clocks.py','clocks_legacy.py'):
            send(h,HERE/f,base+'/bin/'+f,h==A)
    beat('waiting for Kubernetes to report this boot and the baseline hooks')
    cluster,state=poll(lambda:ready(hosts),335)
    need(state['generator']==pins['generator-bin'] and state['observer']==pins['observer-bin'],'live executable')
    need(hosts[A]['boot']==state['worker_boot']==cluster['node']['bootID'],'worker boot')
    pre=dict(hosts=hosts,baseline=state,cluster=cluster,worker_boot=hosts[A]['boot'],pilot_boot=hosts[PILOT]['boot'],
             target_sha256=state['target_sha256'],kernel=state['kernel'],source=lastpush()['sha'],utc=time.time())
    save(out/'preflight.json',pre)
    clocks_legacy.sample([A],out,'admission')
    timing.check_burst(out,'admission',pre['worker_boot'],pre['pilot_boot'])
    beat('idle cluster and private clocks verified')
def restore():
    beat('checking restoration')
    verified={}
    if (out/'preflight.json').exists():
        pre=get(out/'preflight.json')
        state=snapshot()
        verified['baseline']=state
        verified['cluster']=inspect_cluster()
        verified['unchanged']=state==pre['baseline'] and pre['cluster']==verified['cluster']
        if not (out/'clocks/closure.json').exists():
            clocks_legacy.sample([A],out,'closure')
        verified['clock']=timing.check_burst(out,'closure',pre['worker_boot'],pre['pilot_boot'])
    # Delete only the lab workspace created by this reservation. All its
    # measurement files must already have been copied to persistent storage.
    for h in [A,PILOT]:
        if (private/(h+'.dir')).exists():
            command="""import sys,shutil
from pathlib import Path
p=Path('/var/tmp/rg-f1')
assert not p.is_symlink() and p.resolve()==p and (p/'owner').read_text().strip()==sys.argv[1]
known=set(sys.argv[2:])
assert all(d.name in known for d in (p/'data').iterdir())
shutil.rmtree(p)
assert not p.exists()"""
            all_ids=[x.stem for x in (private/'downloaded').glob('*.ok') if re.fullmatch('[a-z][0-9]{2}-[0-9a-f]{12}',x.stem)]
            ssh(h,('sudo -n ' if h==A else '')+'python3 -IBc '+shlex.quote(command)+' '+session+' '+' '.join(all_ids))
            verified[h]=True
    save(out/'restored.json',verified)
    need(verified.get('unchanged',True),'baseline drift')
    beat('restoration verified')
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
def acquire(folder,req):
    code=req['id']
    pre=get(out/'preflight.json')
    state=snapshot()
    save(folder/'baseline.json',state)
    need(state==pre['baseline'],'baseline changed')
    clocks_legacy.sample([A],folder,'before')
    def during():
        time.sleep(1.7)
        clocks_legacy.sample([A],folder,'during')
    with cf.ThreadPoolExecutor(1) as pool:
        clock=pool.submit(during)
        try:
            reply=ssh(A,node+'run',encode(req),timeout=145)
            save(folder/'controller.txt',reply)
        finally:
            try:clock.result()
            finally:
                # The worker archive is fetched before deleting any output.
                for i in range(3):
                    try:
                        data=ssh(A,'sudo -n tar -C '+base+'/data/'+code+' -czf - .',timeout=120)
                        break
                    except Exception:
                        if i==2:raise
                        time.sleep(2)
                save(private/(code+'.tar.gz'),data)
                verify.read_tar(private/(code+'.tar.gz'),folder)
                (private/'downloaded').mkdir(exist_ok=True)
                (private/'downloaded'/(code+'.ok')).touch()
                clocks_legacy.sample([A],folder,'after')
                after=snapshot()
                save(folder/'restored.json',after)
                need(after==state,'unexpected programs or binding')
def attempt(phase,b,retry):
    check()
    code=f'{phase[0]}{b:02d}-'+secrets.token_hex(6)
    d=out/'attempts'/code;d.mkdir(parents=True)
    folder=private/('data-'+code);folder.mkdir()
    req=dict(phase=phase,block=b,id=code,cells=verify.selection(phase,b),retry_of=retry,start_utc=time.time())
    save(folder/'plan.json',req);save(d/'plan.json',req)
    beat(code+' '+phase+' acquiring')
    try:
        try:acquire(folder,req)
        finally:pack(folder,d)
        v=verify.replay(d)
        save(d/'qualified.json',v)
        n=sum(x['completed'] for x in v['rows'])
        save(d/'result.json',dict(id=code,phase=phase,block=b,status='accepted',utc=time.time(),completed=n))
        beat(code+' '+phase+' verified '+str(n)+'/16000')
        return code
    except Exception as exc:
        traceback.print_exc()
        frame=traceback.extract_tb(exc.__traceback__)[-1]
        why=f'{type(exc).__name__} in {frame.name} L{frame.lineno}'
        if isinstance(exc,(ValueError,RuntimeError,AssertionError)) and re.fullmatch(r'[A-Za-z0-9 ._/-]{1,140}',str(exc)):
            why+=' '+str(exc)
        save(d/'result.json',dict(id=code,phase=phase,block=b,status='excluded',reason=why,utc=time.time()))
        beat(code+' held '+why)
        raise
def histories(phase,b):
    rows=[get(p) for p in pub.glob('sessions/*/attempts/*/result.json')]
    return sorted([r for r in rows if r['phase']==phase and r['block']==b],key=lambda r:r['utc'])
def run(phase,b):
    earlier=histories(phase,b)
    if phase in ('primary','profile') and any(v['status']=='accepted' for v in earlier):return
    prev=earlier[-1]['id'] if earlier and earlier[-1]['status']=='excluded' else None
    return attempt(phase,b,prev)
def calibration():
    def control(kind):
        closed=histories(kind,0)
        if closed and closed[-1]['status']=='accepted' and (out/'attempts'/closed[-1]['id']).exists():
            return closed[-1]['id']
        return run(kind,0)
    pil=control('pilot')
    diag=control('diagnostic')
    save(out/'calibrated.json',dict(attempts=[pil,diag],utc=time.time()))
    beat('calibrated')
    end=time.monotonic()+500
    while not (private/'pilot-reviewed').exists():
        if time.monotonic()>end:raise TimeoutError('calibration review timeout')
        time.sleep(2)
def remaining():
    for b in range(1,31):
        run('primary',b)
    run('profile',0)
    beat('segment finished')
try:
    if mode=='collect':
        stage();calibration();remaining()
    elif mode=='restore':restore()
    elif mode=='resume':
        check();need(snapshot()==get(out/'preflight.json')['baseline'],'resume state')
        if not (out/'calibrated.json').exists():calibration()
        need((private/'pilot-reviewed').exists(),'calibration gate')
        remaining()
    else:raise ValueError(mode)
except Exception as exc:
    if not (out/'hold.json').exists():save(out/'hold.json',dict(utc=time.time(),mode=mode,reason=type(exc).__name__))
    raise
finally:close()
