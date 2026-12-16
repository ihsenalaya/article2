from run import *
from controller import challenge,check_clock,get
from protect import filter_trace
from verify_issuer import inspect as verify_issuer
from types import FunctionType
from observe_v2 import Capture,clock
from arm_scope import commit
from qualification import retirement,read_after,scheduled,SPEC
from launch import stage
from linkage import rows
from gates import exception_path
def issue(d,mode,po,obs):
    name=d.name;ns='run-'+name
    cache={q:kub(q) for q in ['-n default get svc kubernetes -ojson','get node '+CP+' -ojson']}
    sign=FunctionType(mint.__code__,dict(mint.__globals__,kub=cache.__getitem__))
    from dispatch import dispatch
    phase=dispatch(here,mode)
    write(d/'dispatch.json',phase)
    p=pipe(PILOT,base+'/metadata '+str(phase['next_ms']));obs.client=p
    def msg(obj):
        p.stdin.write(json.dumps(obj).encode()+b'\n')
        p.stdin.flush()
    msg(po)
    meta=json.loads(p.stdout.readline());obs.meta=meta
    write(d/'initial.json',meta)
    assert meta['name']==name and meta['namespace']==ns
    assert all(get(f)['uid']!=meta['uid'] for f in d.parent.glob('*/initial.json') if f.parent!=d)
    signed=sign(name,meta['uid'],32182,d)
    msg(dict(mode=mode,raw=signed['raw']))
    records=p.stdout.read()
    write(d/'metadata.jsonl',records)
    assert p.wait(8)==0
    changes=rows(d/'metadata.jsonl')
    assert changes[-1]['count']==len(changes)-1
    write(d/'verified.json',verify_issuer(d,private))
    def done():
        obj=json.loads(kub('-n '+ns+' get pod '+name+' -ojson'))
        return obj['status']['phase'] in ['Failed','Succeeded']
    wait_for(done,100 if mode=='retry' else 30,'fixture not terminated')
    time.sleep(2)
def acquire(mode,i,po,rbac):
    name=po['metadata']['name'];ns='run-'+name
    d=here/'challenges'/name
    d.mkdir(parents=True,exist_ok=False)
    trial=next(e['value'] for e in po['spec']['containers'][0]['env'] if e['name']=='RG_S_TRIAL')
    write(d/'fixture.json',po)
    write(d/'request.json',dict(mode=mode,archive_id=name,attempt=i+1,utc=time.time_ns()))
    print(name,mode,i+1,flush=True)
    agent=identity()
    assert agent['ready'] and not agent['restarts'] and agent['image']==images['baseline-agent']
    obs=Capture(d,agent)
    write(d/'agent-before.json',agent)
    write(d/'before.json',clean())
    kub('create namespace '+ns)
    for obj in rbac:kub('create -f -',body=json.dumps(obj).encode())
    from namespace_ready import ready
    write(d/'namespace-ready.json',ready(lambda *a:kub(' '.join(a)),ns,bool(rbac)))
    proc=pipe(PILOT,'RG_S_TRIAL='+trial+' RG_S_PILOT=10.44.1.30 timeout 125 python3 -Bu '+base+'/receiver.py > '+base+'/'+name+'.receipts')
    try:
        wait_for(lambda:remote('test -s '+base+'/'+name+'.receipts && echo yes || true').strip(),8,'witness not ready')
        obs.open()
        write(d/'trace-begin.json',capture(name,'open'))
        issue(d,mode,po,obs)
    finally:
        proc.terminate()
        try:proc.wait(3)
        except sp.TimeoutExpired:proc.kill()
        write(d/'witness.jsonl',remote('cat '+base+'/'+name+'.receipts'))
        if (d/'trace-begin.json').exists():write(d/'trace-end.json',capture(name,'close'))
        extract(d,name)
        try:
            if (d/'initial.json').exists():
                teardown(d,name)
                write(d/'agent-stable.json',identity())
                uid=get(d/'initial.json')['uid']
                lines=kub('-n runtime-guard-agent-system logs daemonset/runtime-guard-agent-a --since=185s').splitlines(True)
                write(d/'post-clean.log',b''.join(l for l in lines if name.encode() in l or uid.encode() in l))
        finally:obs.close()
    assert get(d/'status.json')['phase']=='Succeeded'
    assert agent==get(d/'agent-after.json')==get(d/'agent-stable.json')
    assert len(rows(d/'probe.jsonl'))==1000
    stage(name+'-retired')
    delayed=read_after(get(d/'after.json'),lambda:snapshot())
    write(d/'after-delayed.json',delayed)
    write(d/'agent-delayed.json',identity())
    retirement([get(d/(n+'.json')) for n in ('before','after','after-stable','after-delayed')],
        [get(d/('agent-'+n+'.json')) for n in ('before','after','stable','delayed')])
    stage(name+'-delayed')
    return d
