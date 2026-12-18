"""Lease and power supervisor for a single E9 reservation. Windows host, separate process from collection."""
import os,sys,hashlib,time,datetime,concurrent.futures as cf,subprocess as sp,secrets,json,math,shutil
from pathlib import Path
from transport import LAB,HERE,A,B,CP,PILOT
HOME=Path(os.environ['E9_HOME'])
PUB=Path(os.environ['E9_PUB'])
GROUP='rg-runtimeguard-r1r2-cpu-v2-20261209'
SUB=json.loads((LAB/'account.json').read_bytes())['id']
az=str(Path(shutil.which('az')).resolve().parents[1]/'python.exe')
def azure(*args):
    p=sp.run([az,'-IBm','azure.cli',*args,'--only-show-errors','--subscription',SUB,'-o','json'],
             capture_output=True,timeout=140)
    if p.returncode:raise RuntimeError('Azure '+' '.join(args[:2])+' failed')
    return json.loads(p.stdout or b'null')

def state():
    assert GROUP=='rg-runtimeguard-r1r2-cpu-v2-20261209'
    rows=azure('vm','list','-d','-g',GROUP,'--query','[].{name:name,vmId:vmId,location:location,tags:tags,size:hardwareProfile.vmSize,state:powerState}')
    assert len(rows)==4 and {v['name'] for v in rows}=={A,B,CP,PILOT}
    for v in rows:
        n=v['name']
        assert v['location']=='eastus2' and v['tags']['campaign']==GROUP[3:] and v['tags']['rebuild']=='20261215'
        assert v['tags']['role']==n[13:] and v['size']==('Standard_D8s_v7' if n in (A,B) else 'Standard_D4s_v7')
        assert v['vmId']==json.loads((LAB/(n+'.new.json')).read_bytes())['properties']['vmId']
    return {v['name']:v['state'] for v in rows}

def ledger():
    cmd=['docker','run','--rm','--pull','never','-i','--network','none','--user','1000:1000','-w','/code']
    for src,dst,ro in [(LAB/'rgcc01-local/allocations.jsonl','ledger',False),
            (LAB/'runtimeguard-s-supervisor.lock','supervisor',False),(LAB/'runtimeguard-s.lock','runtime',False),
            (LAB/'qualification.lock','qualification',False),(HERE/'lease.py','lease.py',True),
            (LAB/'qcpu3/final-replay/campaigns/r1-r2-cpu-v2-20261209/protocol/CPU-20261216','code',True)]:
        cmd+=['--mount',f'type=bind,source={src},target=/{dst}'+(',readonly' if ro else '')]
    return sp.Popen(cmd+['python:3.10-alpine','python3','-B','-c','exec(open("/lease.py").read())'],stdin=sp.PIPE,stdout=sp.PIPE)
def ask(p,data=None):
    if data:
        p.stdin.write(json.dumps(data).encode()+b'\n')
        p.stdin.flush()
    return json.loads(p.stdout.readline())
def save(path,data):
    temp=path.with_suffix('.tmp')
    temp.write_text(json.dumps(data,indent=2)+'\n')
    temp.replace(path)
def main():
    op=sys.argv[1]
    assert __debug__ and op in ['check','solo','split']
    group=ledger()
    prior=ask(group)
    print('admission',prior,flush=True)
    views=state()
    print(views,flush=True)
    if op=='check':
        group.stdin.close();assert group.wait(20)==0;return
    assert set(views.values())=={'VM deallocated'}
    split=op=='split'
    roles=[CP,A,PILOT]+([B] if split else [])
    key=secrets.token_hex(16)
    name=datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ')+'-'+op
    priv=HOME/name
    out=PUB/'sessions'/name
    for d in (priv,out):d.mkdir(parents=True,exist_ok=False)
    os.environ['E9_PRIVATE']=str(priv)
    start=time.monotonic()
    epoch=time.time()
    def elapsed():return max(time.monotonic()-start,time.time()-epoch)
    def log(**row):
        with (out/'power.jsonl').open('a') as f:print(json.dumps(dict(utc=time.time(),elapsed=elapsed(),**row)),file=f,flush=True)
        print(row,flush=True)
    log(initial=views)
    limit=int(sys.argv[2])
    assert 1800<=limit<=21600
    session=ask(group,dict(cmd='claim',key=key,split=split,seconds=limit))
    claimed=[]
    job=None
    def dispatch(verb,nodes):
        with cf.ThreadPoolExecutor(4) as pool:
            list(pool.map(lambda n:azure('vm',verb,'-g',GROUP,'-n',n,'--no-wait'),nodes))
    def run(action,timeout):
        nonlocal job
        job=sp.Popen([sys.executable,'-Bu',HERE/'run.py',action,name],cwd=HERE)
        birth=elapsed()
        while job.poll() is None:
            time.sleep(3)
            if action=='collect':
                since=(priv/'progress').stat().st_mtime if (priv/'progress').exists() else epoch
                if time.time()-since>600 or (priv/'stop').exists():break
            if elapsed()>timeout:break
        if job.poll() is None:
            job.kill();job.wait();log(stopped=action)
        log(action=action,rc=job.returncode)
        return job.returncode==0
    try:
        save(priv/'lease.json',session['pending'])
        log(roles=roles,limit=limit,hourly=session['pending']['hourly'])
        assert set(state().values())=={'VM deallocated'}
        claimed.extend(roles)
        dispatch('start',roles)
        while elapsed()<480:
            time.sleep(6)
            views=state()
            log(views=views)
            if all(views[n]=='VM running' for n in roles):break
        else:raise TimeoutError('start')
        if not run('collect',limit-1200):raise RuntimeError('collection held')
    finally:
        if job and job.poll() is None:job.kill();job.wait()
        if (priv/'staging').exists():
            try:
                if not run('restore',limit-420):log(restore='incomplete')
            except Exception as e:log(restore=type(e).__name__)
        exit_at=time.time()
        while True:
            try:
                views=state()
                log(views=views)
                if all(views[n]=='VM deallocated' for n in claimed):break
                assert session['pending']['key']==key
                last=json.loads((LAB/'rgcc01-local/allocations.jsonl').read_text().splitlines()[-1])
                assert last['event']=='open' and last['key']==key
                dispatch('deallocate',[n for n in claimed if views[n] not in ('VM deallocated','VM deallocating')])
            except Exception as e:log(error=type(e).__name__)
            time.sleep(10)
        if claimed:
            final={n:'PowerState/deallocated' for n in roles}
            confirmed=ask(group,dict(cmd='release',key=key,views=final,exit=exit_at,elapsed=elapsed()))
            log(confirmed=final,totals=confirmed)
        group.stdin.close();group.wait(30)
if __name__=='__main__':main()
