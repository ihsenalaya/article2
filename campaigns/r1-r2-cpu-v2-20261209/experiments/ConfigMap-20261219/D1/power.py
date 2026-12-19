"""Windows D1 power supervisor, separate from collection.

power.py check
power.py solo 5400 or power.py split 4200

power.py release YYYYMMDDTHHMMSSZ-solo

The last form only checks already-deallocated VMs and closes an interrupted
reservation. It can neither start nor deallocate a machine.
"""
import os,sys,time,datetime,concurrent.futures as cf,subprocess as sp,secrets,json,shutil
import re,threading,queue
from pathlib import Path
from transport import LAB,HERE,A,B,CP,PILOT
HOME=Path(os.environ['D1_HOME'])
PUB=Path(os.environ['D1_PUB'])
GROUP='rg-runtimeguard-r1r2-cpu-v2-20261209'
SUB=json.loads((LAB/'account.json').read_bytes())['id']
az=str(Path(shutil.which('az')).resolve().parents[1]/'python.exe')
OFF='PowerState/deallocated'
JOURNAL=LAB/'rgcc01-local/allocations.jsonl'

def need(condition,message):
    if not condition:raise RuntimeError(message)

def azure(*args):
    p=sp.run([az,'-IBm','azure.cli',*args,'--only-show-errors','--subscription',SUB,'-o','json'],
             capture_output=True,timeout=140)
    if p.returncode:raise RuntimeError('Azure '+' '.join(args[:2])+' failed')
    return json.loads(p.stdout or b'null')

def state():
    need(GROUP=='rg-runtimeguard-r1r2-cpu-v2-20261209','campaign group')
    rows=azure('vm','list','-d','-g',GROUP,'--query','[].{name:name,vmId:vmId,location:location,tags:tags,size:hardwareProfile.vmSize,state:powerState}')
    need(len(rows)==4 and {v['name'] for v in rows}=={A,B,CP,PILOT},'unexpected VM roster')
    for v in rows:
        n=v['name']
        need(v['location']=='eastus2' and v['tags']['campaign']==GROUP[3:] and v['tags']['rebuild']=='20261215','wrong campaign or region')
        need(v['tags']['role']==n[13:] and v['size']==('Standard_D8s_v7' if n in (A,B) else 'Standard_D4s_v7'),'unexpected role or size')
        need(v['vmId'] and v['vmId']==json.loads((LAB/(n+'.new.json')).read_bytes())['properties']['vmId'],'VM identity changed')
    return {v['name']:v['state'] for v in rows}

def instance_views(roles):
    def observe(n):
        codes=azure('vm','get-instance-view','-g',GROUP,'-n',n,'--query',
                    "instanceView.statuses[?starts_with(code, 'PowerState/')].code")
        need(isinstance(codes,list) and len(codes)==1,'ambiguous instance view')
        return codes[0]
    with cf.ThreadPoolExecutor(4) as pool:
        return dict(zip(roles,pool.map(observe,roles)))

def ledger(close_only=False):
    cmd=['docker','run','--rm','--pull','never','-i','--network','none','--user','1000:1000','-w','/code']
    if close_only:cmd+=['-e','D1_CLOSE_ONLY=1']
    for src,dst,ro in [(JOURNAL,'ledger',False),
            (LAB/'runtimeguard-s-supervisor.lock','supervisor',False),(LAB/'runtimeguard-s.lock','runtime',False),
            (LAB/'qualification.lock','qualification',False),(HERE/'lease.py','lease.py',True),
            (LAB/'qcpu3/final-replay/campaigns/r1-r2-cpu-v2-20261209/protocol/CPU-20261216','code',True)]:
        cmd+=['--mount',f'type=bind,source={src},target=/{dst}'+(',readonly' if ro else '')]
    return sp.Popen(cmd+['python:3.10-alpine','python3','-B','-c','exec(open("/lease.py").read())'],stdin=sp.PIPE,stdout=sp.PIPE)
def ask(p,data=None,timeout=45):
    need(p.poll() is None,'lease service unavailable')
    if data:
        p.stdin.write(json.dumps(data).encode()+b'\n')
        p.stdin.flush()
    receipt=queue.Queue(1)
    threading.Thread(target=lambda:receipt.put(p.stdout.readline()),daemon=True).start()
    try:reply=receipt.get(timeout=timeout)
    except queue.Empty:raise TimeoutError('lease service unresponsive')
    need(reply,'lease service refused request')
    return json.loads(reply)

def save(path,data):
    temp=path.with_suffix('.tmp')
    with temp.open('x') as out:
        out.write(json.dumps(data,indent=2)+'\n')
        out.flush()
        os.fsync(out.fileno())
    temp.replace(path)
def owned(pending,key,roles):
    need(pending and pending['event']=='open' and pending['experiment']=='D1'
         and pending['key']==key and sorted(pending['roles'])==sorted(roles),
         'different reservation')
    last=json.loads(JOURNAL.read_bytes().splitlines()[-1])
    need(last==pending,'ledger changed')

def shutdown_service(group):
    try:
        group.stdin.close()
    except BrokenPipeError:
        pass
    try:
        group.wait(30)
    except sp.TimeoutExpired:
        group.terminate()
        raise

def append(out,elapsed,**row):
    event=dict(utc=time.time(),elapsed=elapsed,**row)
    with (out/'power.jsonl').open('a') as f:
        print(json.dumps(event),file=f,flush=True)
    print(row,flush=True)

def close_interrupted(name,group,prior):
    need(re.fullmatch(r'[0-9]{8}T[0-9]{6}Z-(solo|split)',name),'expected a session name')
    priv=HOME/name
    out=PUB/'sessions'/name
    need(priv.is_dir() and out.is_dir(),'missing session directories')
    roles=[CP,A,PILOT]+([B] if name.endswith('-split') else [])
    intent=priv/'intent.json'
    private=json.loads((intent if intent.exists() else priv/'lease.json').read_bytes())
    pending=prior['pending']
    owned(pending,private['key'],roles)
    if (priv/'lease.json').exists():
        need(json.loads((priv/'lease.json').read_bytes())==pending,'private lease mismatch')
    inventory=state()
    final=instance_views(roles)
    elapsed=max(0,time.time()-private.get('origin_utc',pending['epoch']))
    append(out,elapsed,recovery_views=final,inventory=inventory)
    need(all(inventory[n]=='VM deallocated' and final[n]==OFF for n in roles),
         'release refused, all enrolled instances must already be deallocated')
    owned(pending,private['key'],roles)
    totals=ask(group,dict(cmd='release',key=private['key'],views=final,exit=None,elapsed=elapsed))
    append(out,elapsed,confirmed=final,totals=totals,interrupted=True)

def dispatch(verb,nodes):
    need(verb in ('start','deallocate') and set(nodes)<={CP,A,B,PILOT},'invalid power action')
    with cf.ThreadPoolExecutor(4) as pool:
        list(pool.map(lambda n:azure('vm',verb,'-g',GROUP,'-n',n,'--no-wait'),nodes))

def supervise(op,limit,group,views,resume=None):
    need(2100<=limit<=21600,'allow 900 s of work and 1200 s for restoration and release')
    if not resume:need(set(views.values())=={'VM deallocated'},'lab in use')
    split=op=='split'
    need(split,'D1 needs both workers')
    roles=[CP,A,PILOT]+([B] if split else [])
    key=secrets.token_hex(16)
    name=resume or datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ')+'-'+op
    priv=HOME/name
    out=PUB/'sessions'/name
    if not resume:
        for d in (priv,out):d.mkdir(parents=True,exist_ok=False)
    os.environ['D1_PRIVATE']=str(priv)
    start=time.monotonic()
    epoch=time.time()
    previous=0
    def elapsed():return max(previous+time.monotonic()-start,time.time()-epoch)
    def log(**row):
        # A failed export must never strand powered machines.
        try:
            append(out,elapsed(),**row)
        except OSError:
            try:print('power log unavailable',file=sys.stderr,flush=True)
            except OSError:pass

    if resume:
        pending=json.loads((priv/'lease.json').read_bytes())
        intent=json.loads((priv/'intent.json').read_bytes())
        key=intent['key']
        epoch=min(pending['epoch'],intent['origin_utc'])
        previous=time.time()-epoch
        need(0<previous<limit-2400 and pending['deadline']-pending['epoch']==limit,'reservation expired')
        need(all(views[n]==('VM running' if n in roles else 'VM deallocated') for n in views),'inventory changed')
        need((priv/'pilot-reviewed').exists() and (priv/'staging').exists(),'not a calibrated reservation')
    else:
        append(out,elapsed(),session=name,initial=views)
        save(priv/'intent.json',dict(key=key,origin_utc=epoch,roles=roles))
        session=ask(group,dict(cmd='claim',key=key,split=split,seconds=limit))
        pending=session['pending']
    owned(pending,key,roles)
    launched=False
    job=None
    def run(action,timeout):
        nonlocal job
        if elapsed()>=timeout:return False
        owned(pending,key,roles)
        if action in ('collect','resume'):
            need(group.poll() is None,'lease service lost')
        job=sp.Popen([sys.executable,'-Bu',HERE/'run.py',action,name],cwd=HERE)
        active_at=elapsed()
        last_change=None
        while job.poll() is None:
            time.sleep(3)
            if action in ('collect','resume'):
                if group.poll() is not None:
                    log(hold='lease service lost')
                    break
                try:stamp=(priv/'progress').stat().st_mtime_ns
                except FileNotFoundError:stamp=None
                if stamp is not None and stamp!=last_change:
                    active_at=elapsed()
                    last_change=stamp
                if elapsed()-active_at>600 or (priv/'stop').exists():break
            if elapsed()>timeout:break
        if job.poll() is None:
            job.kill()
            job.wait()
            log(stopped=action)
        log(action=action,rc=job.returncode)
        return job.returncode==0
    restored=True
    try:
        if not resume:
            save(priv/'lease.json',pending)
            log(roles=roles,limit=limit,hourly=pending['hourly'],reservation=pending['experiment'])
            need(set(state().values())=={'VM deallocated'},'lab in use after claim')
        owned(pending,key,roles)
        need(group.poll() is None,'lease service lost')
        launched=True
        if resume:
            log(resumed=name,views=views,original_deadline=pending['deadline'])
        else:
            dispatch('start',roles)
            while elapsed()<480:
                time.sleep(6)
                need(group.poll() is None,'lease service lost')
                views=state()
                log(views=views)
                if all(views[n]=='VM running' for n in roles):break
            else:raise TimeoutError('start')
        more=run('resume' if resume else 'collect',limit-1200)
        while not more:
            # Only a closed acquisition failure may be diagnosed under
            # the same exclusive reservation. Never cross the exit reserve.
            records=list((out/'attempts').glob('*/result.json'))
            if not records or (priv/'stop').exists():break
            newest=max(records,key=lambda q:q.stat().st_mtime_ns)
            row=json.loads(newest.read_bytes())
            if row['status']!='held' or (out/'attempts'/row['id']/'restart.json').exists():break
            marker=priv/('retry-'+row['id'])
            log(review=row['id'])
            until=min(elapsed()+360,limit-1600)
            while elapsed()<until and not marker.exists() and not (priv/'stop').exists() and group.poll() is None:
                time.sleep(2)
            if not marker.exists() or elapsed()>=until or (priv/'stop').exists():break
            save(newest.parent/'restart.json',dict(attempt=row['id'],utc=time.time()))
            more=run('resume',limit-1200)
        if not more:raise RuntimeError('collection held')
    finally:
        if job and job.poll() is None:
            job.kill()
            job.wait()
        if launched and (priv/'staging').exists():
            try:
                restored=run('restore',limit-420)
                if not restored:log(restore='incomplete')
            except Exception as e:
                restored=False
                log(restore=type(e).__name__)
        # Accounting uses the ledger's UTC clock at both boundaries. Host
        # elapsed time additionally bounds the full powered interval.
        exit_at=None
        try:
            exit_at=ask(group,dict(cmd='exit_clock',key=key),timeout=10)['exit']
        except Exception as e:
            log(lease_clock=type(e).__name__)
        while True:
            try:
                views=state()
                log(views=views)
                owned(pending,key,roles)
                if all(views[n]=='VM deallocated' for n in roles):
                    final=instance_views(roles)
                    log(instance_views=final)
                    if all(final[n]==OFF for n in roles):break
                if launched:
                    targets=[n for n in roles if views[n] not in ('VM deallocated','VM deallocating')]
                    if targets:
                        log(deallocation_requested=targets)
                        dispatch('deallocate',targets)
            except Exception as e:
                log(verification_error=type(e).__name__)
            if not launched:
                raise RuntimeError('no start requested, close only after external release: power.py release '+name)
            time.sleep(10)
        # If Docker disappeared, do not launch anything again. The on-disk
        # private intent and exact pending lease allow safe close-only recovery.
        if exit_at is None or group.poll() is not None:
            raise RuntimeError('deallocation observed, run power.py release '+name)
        confirmed=ask(group,dict(cmd='release',key=key,views=final,exit=exit_at,elapsed=elapsed()))
        log(confirmed=final,totals=confirmed)
    need(restored,'restoration incomplete')

def main():
    if not __debug__:raise RuntimeError('run the supervisor without Python optimization')
    op=sys.argv[1]
    need(op in ('check','solo','split','release','resume'),'unknown action')
    need(len(sys.argv)==(2 if op=='check' else 3),'wrong argument count')
    group=ledger(close_only=op in ('release','resume'))
    try:
        prior=ask(group)
        if op=='resume':
            name=sys.argv[2]
            need(re.fullmatch(r'[0-9]{8}T[0-9]{6}Z-(solo|split)',name),'expected session')
            pending=prior['pending']
            need(pending and pending==json.loads((HOME/name/'lease.json').read_bytes()),'wrong reservation')
            supervise(name.split('-')[-1],pending['deadline']-pending['epoch'],group,state(),resume=name)
            return
        if op=='release':
            close_interrupted(sys.argv[2],group,prior)
            return
        need(not prior['pending'],'occupied')
        print('admission',prior,flush=True)
        views=state()
        print(views,flush=True)
        if op!='check':supervise(op,int(sys.argv[2]),group,views)
    finally:
        shutdown_service(group)

if __name__=='__main__':main()
