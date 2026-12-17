"""Failure and scope controls, outside formal S1/S2."""
from run import *
import contextlib
def invoke(d,name,case):
    ns='run-'+name
    kub('create namespace '+ns)
    from namespace_ready import ready as namespace_ready
    write(d/'namespace-ready.json',namespace_ready(lambda *a:kub(' '.join(a)),ns,False))
    trial=secrets.token_hex(16)
    fixture=dict(apiVersion='v1',kind='Pod',metadata=dict(name=name,namespace=ns),
        spec=dict(nodeName=worker,restartPolicy='Never',automountServiceAccountToken=False,
        terminationGracePeriodSeconds=1,activeDeadlineSeconds=90,
        containers=[dict(name='probe',image=images['common-probe'],imagePullPolicy='Never',command=['/probe'],
        env=[dict(name='GODEBUG',value='asyncpreemptoff=1'),dict(name='RG_S_TRIAL',value=trial),dict(name='RG_S_PILOT',value='10.44.1.30')])]))
    if case!='sc03':fixture['spec']['runtimeClassName']='rgstartup'
    write(d/'fixture.json',fixture)
    send(PILOT,frozen/'tools/receiver.py',base+'/receiver.py')
    proc=pipe(PILOT,'RG_S_TRIAL='+trial+' RG_S_PILOT=10.44.1.30 timeout '+str({'sc08':56,'sc02':56,'sc04':12,'sc03':22}[case])+' python3 -Bu '+base+'/receiver.py > '+base+'/'+name+'.receipts')
    try:
        wait_for(lambda:remote('test -s '+base+'/'+name+'.receipts && echo yes || true').strip(),8,'witness not ready')
        if case=='sc04':
            # Simulate agent IPC unavailability without restarting it or changing its maps.
            ssh(worker,'sudo -n mv /run/rg-s/agent.sock /run/rg-s/offline.sock')
        try:
            meta=json.loads(kub('create -f - -ojson',body=json.dumps(fixture).encode()))['metadata']
            write(d/'initial.json',meta)
            uid=meta['uid']
            if case=='sc08':
                import uuid
                different=str(uuid.uuid4())
                assert different!=uid
                issued=mint(name,different,32182,d)
                kub('create -f -',body=base64.b64decode(issued['raw']))
                kub('-n '+ns+' patch aiplacementdecision '+name+' --subresource=status --type=merge --patch-file=/dev/stdin',body=json.dumps(dict(status=dict(decision='allow'))).encode())
                time.sleep(2)
                issued_obj=json.loads(kub('-n '+ns+' get aiplacementdecision '+name+' -ojson'))
                assert issued_obj['status']['decision']=='allow'
                write(d/'challenge.json',dict(authorized_uid=different,observed_uid=uid,decision_id=issued['decision_id'],verified=True))
            if case=='sc02':
                def provisional():
                    text=kub('-n runtime-guard-agent-system logs daemonset/runtime-guard-agent-a --since=50s').decode()
                    m=re.search(r'startup provisional.*?uid='+uid+r' leaf=(\d+) pid=(\d+).*?clean=true',text)
                    return tuple(map(int,m.groups())) if m else None
                begin=time.monotonic()
                pair=None
                while not pair and time.monotonic()-begin<15:
                    pair=provisional()
                assert pair
                leaf,pid=pair
                snap=snapshot([str(leaf)])
                write(d/'provisional.json',snap)
                code=(here/'trusted.py').read_bytes()
                probe=ssh(worker,f'sudo -n python3 -B - {uid} {pid} {leaf}',body=code)
                write(d/'trusted.json',json.loads(probe.stdout))
            def ended():
                obj=json.loads(kub('-n '+ns+' get pod '+name+' -ojson'))
                return obj['status']['phase'] in ['Failed','Succeeded']
            wait_for(ended,67,'termination')
            time.sleep(.6)
        finally:
            if case=='sc04':ssh(worker,'sudo -n mv /run/rg-s/offline.sock /run/rg-s/agent.sock')
    finally:
        proc.terminate()
        try:proc.wait(3)
        except sp.TimeoutExpired:proc.kill()
        write(d/'witness.jsonl',remote('cat '+base+'/'+name+'.receipts'))
def one(case):
    d=here/'controls'/case
    assert not d.exists(), 'no implicit control retry'
    d.mkdir(parents=True)
    name='rgs-'+case+'-'+secrets.token_hex(4)
    write(d/'before.json',clean())
    write(d/'agent-before.json',identity())
    write(d/'trace-begin.json',capture(name,'open'))
    try:invoke(d,name,case)
    finally:
        write(d/'trace-end.json',capture(name,'close'))
        extract(d,name)
        teardown(d,name)
    assert (d/'agent-before.json').read_bytes()==(d/'agent-after.json').read_bytes()
    obj=json.loads((d/'status.json').read_bytes())
    logs=(d/'witness.jsonl').read_text().splitlines()
    events=json.loads((d/'trace-end.json').read_bytes())['trace']
    count=sum('sched_process_exec: filename=/probe ' in l for l in events)
    if case=='sc03':
        assert obj['phase']=='Succeeded' and count==1 and len(logs)==1001
        assert len({json.loads(s)['id'] for s in logs[1:]})==1000
    else:
        assert obj['phase']=='Failed' and count==0 and len(logs)==1
        assert 'hook' in str(obj['containerStatuses'][0]['state']['terminated']).lower()
        if case=='sc02':
            a=json.loads((d/'trusted.json').read_bytes())
            assert a['errno']==1 and ('tid='+str(a['tid'])+' ') in (d/'agent.log').read_text()
    write(d/'check.json',dict(exec_count=count,receipts=len(logs)-1,phase=obj['phase']))
    print(case,'validated',flush=True)
if __name__=='__main__':
    for c in sys.argv[1:]:one(c)
