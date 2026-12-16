"""Dedicated metadata races only. Never imported by the formal controller."""
from run import *
from controller import challenge,check_clock,get
from protect import filter_trace
from verify_issuer import inspect as verify_issuer
from types import FunctionType

def fixture(name):
    trial=secrets.token_hex(16)
    return trial,dict(apiVersion='v1',kind='Pod',metadata=dict(name=name,namespace='run-'+name),
        spec=dict(nodeName=worker,restartPolicy='Never',automountServiceAccountToken=False,
        terminationGracePeriodSeconds=1,activeDeadlineSeconds=90,
        containers=[dict(name='probe',image=images['common-probe'],imagePullPolicy='Never',command=['/probe'],
        env=[dict(name='GODEBUG',value='asyncpreemptoff=1'),dict(name='RG_S_TRIAL',value=trial),dict(name='RG_S_PILOT',value='10.44.1.30')])]))

def stimulus(d,mode,name,po):
    ns='run-'+name
    # Freeze just the two read-only API address lookups before creating this Pod.
    cache={q:kub(q) for q in ['-n default get svc kubernetes -ojson','get node '+CP+' -ojson']}
    issue=FunctionType(mint.__code__,dict(mint.__globals__,kub=cache.__getitem__))
    p=pipe(PILOT,base+'/metadata')
    def send_json(obj):
        p.stdin.write(json.dumps(obj).encode()+b'\n')
        p.stdin.flush()
    send_json(po)
    meta=json.loads(p.stdout.readline())
    write(d/'initial.json',meta)
    assert meta['name']==name and meta['namespace']==ns
    signed=issue(name,meta['uid'],32182,d)
    send_json(dict(mode=mode,raw=signed['raw']))
    records,err=p.communicate(timeout=28)
    write(d/'metadata.jsonl',records)
    assert not p.returncode,err[:160]
    changes=list(map(json.loads,records.splitlines()))
    assert changes[-1]['count']==len(changes)-1>0
    write(d/'verified.json',verify_issuer(d,private))
    if mode=='retry':
        first=changes[0]
        key='runtime-guard.ai/enforcement-ready-at'
        write(d/'conflict-pod.json',dict(metadata=dict(name=name,uid=meta['uid'],resourceVersion=first['rv'],
            annotations={key:first['ready_at']} if first['ready_at'] else {})))
        time.sleep(4)
        after=json.loads(kub('-n '+ns+' get pod '+name+' -ojson'))['metadata']
        write(d/'retry-pod.json',dict(metadata=dict(name=after['name'],uid=after['uid'],resourceVersion=after['resourceVersion'],
            annotations={k:v for k,v in after.get('annotations',{}).items() if k==key})))
        write(d/'retry-P.json',kub('-n '+ns+' get runtimesecuritypolicy '+name+' -ojson'))
    def done():
        obj=json.loads(kub('-n '+ns+' get pod '+name+' -ojson'))
        return obj['status']['phase'] in ['Failed','Succeeded']
    wait_for(done,30,'fixture not terminated')
    time.sleep(2)

def attempt(mode):
    check_clock(private)
    assert mode in ('disappearance','retry')
    root=here/'challenges'
    assert not (root/mode).exists()
    name='rgs-check-'+secrets.token_hex(6)
    d=root/name
    d.mkdir(parents=True)
    trial,po=fixture(name)
    write(d/'fixture.json',po)
    write(d/'request.json',dict(mode=mode,archive_id=name,utc=time.time_ns()))
    print(name,mode,flush=True)
    write(d/'agent-before.json',select('baseline'))
    write(d/'before.json',clean())
    send(PILOT,frozen/'tools/receiver.py',base+'/receiver.py')
    kub('create namespace run-'+name)
    proc=pipe(PILOT,'RG_S_TRIAL='+trial+' RG_S_PILOT=10.44.1.30 timeout 35 python3 -Bu '+base+'/receiver.py > '+base+'/'+name+'.receipts')
    try:
        wait_for(lambda:remote('test -s '+base+'/'+name+'.receipts && echo yes || true').strip(),8,'witness not ready')
        write(d/'trace-begin.json',capture(name,'open'))
        stimulus(d,mode,name,po)
    finally:
        proc.terminate()
        try:proc.wait(3)
        except sp.TimeoutExpired:proc.kill()
        write(d/'witness.jsonl',remote('cat '+base+'/'+name+'.receipts'))
        if (d/'trace-begin.json').exists():write(d/'trace-end.json',capture(name,'close'))
        extract(d,name)
        if (d/'initial.json').exists():
            teardown(d,name)
            uid=get(d/'initial.json')['uid']
            lines=kub('-n runtime-guard-agent-system logs daemonset/runtime-guard-agent-a --since=160s').splitlines(True)
            write(d/'post-clean.log',b''.join(l for l in lines if name.encode() in l or uid.encode() in l))
    assert get(d/'status.json')['phase']=='Succeeded'
    assert get(d/'agent-before.json')==get(d/'agent-after.json')
    assert len((d/'probe.jsonl').read_text().splitlines())==1000
    try:
        assert challenge(d,mode=='retry')==uid
        result='confirmed'
    except (ValueError,AssertionError,RuntimeError) as exc:
        if str(exc) not in ('no parent conflict observed','retry path not demonstrated'):raise
        result=str(exc)
    write(d/'outcome.json',dict(mode=mode,uid=uid,result=result))
    filter_trace(d)
    if result=='confirmed':d.rename(root/mode)
    print(mode,result,flush=True)
    return result=='confirmed'
