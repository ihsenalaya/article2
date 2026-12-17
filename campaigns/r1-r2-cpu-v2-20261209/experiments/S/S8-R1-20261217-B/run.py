from orchestrate import *
from qualify import wait_for
import datetime,re
def record(p,**fields):
    with p.open('a') as f:
        line=json.dumps(dict(utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),**fields))
        f.write(line+'\n');f.flush();os.fsync(f.fileno())
        print(line,flush=True)
def capture(name,action):
    assert re.fullmatch('rgs-[a-z0-9-]+',name)
    return json.loads(ssh(worker,'sudo -n python3 -B '+base+'/capture.py '+name+' '+action).stdout)
def node_agent_log(seconds):
    """The agent log of the last `seconds` from every log file of the node (survives kubelet rotation)."""
    out=ssh(worker,'sudo -n python3 -B '+base+'/worker.py agentlog '+str(int(seconds))).stdout
    assert out.strip(),'empty agent log'
    return out
def extract(d,name):
    ns='run-'+name
    data=kub('-n '+ns+' get pod '+name+' --ignore-not-found -ojson')
    if not data:return
    obj=json.loads(data)
    uid=obj['metadata']['uid']
    write(d/'status.json',obj['status'])
    diag=kub('-n '+ns+' get events -ojson')
    events=[dict(reason=x['reason'],message=x.get('message','')[:1024],time=x.get('lastTimestamp')) for x in json.loads(diag)['items'] if x['involvedObject']['name']==name]
    write(private/(name+'.events'),events)
    write(d/'events.json',[dict(reason=e['reason'],time=e['time'],sha256=hashlib.sha256(e['message'].encode()).hexdigest()) for e in events])
    logs=node_agent_log(185)
    write(d/'agent.log',b''.join(line for line in logs.splitlines(True) if name.encode() in line or uid.encode() in line or b'startup connect' in line))
    calls=ssh(worker,"sudo -n cat /opt/rg-s/invocations.jsonl",check=False)
    if calls.returncode==0:write(d/'invocations.jsonl',calls.stdout)
    for container in [c['name'] for c in obj['spec']['containers']+obj['spec'].get('initContainers',[])]:
        if not (d/(container+'.jsonl')).exists():
            out=ssh(PILOT,'./bin/kubectl --kubeconfig=.kube/runtimeguard-campaign -n '+ns+' logs '+name+' -c '+container,check=False)
            if out.stdout:write(d/(container+'.jsonl'),out.stdout)
def teardown(d,name):
    if kub('get namespace run-'+name+' --ignore-not-found -o name').strip():
        retire(name)
        wait_for(lambda:not kub('get namespace run-'+name+' --ignore-not-found -o name').strip(),45,'namespace deletion')
    time.sleep(2.2)
    report=kub('-n aiops-system get runtimeplacementevidence '+name+' --ignore-not-found -ojson')
    if report:
        assert json.loads(report)['status']['podUID']==json.loads((d/'initial.json').read_bytes())['uid']
        write(d/'T-last.json',report)
        kub('-n aiops-system delete runtimeplacementevidence '+name+' --wait=true --timeout=12s')
    s=snapshot()
    write(d/'after.json',s)
    last=identity()
    write(d/'agent-after.json',last)
    # Preserve the first read even if subsequent cleanup succeeds.
    first=json.loads((d/'before.json').read_bytes())
    continuity(first,s)
    clean_snapshot(s)
    time.sleep(2.1)
    final=snapshot()
    write(d/'after-stable.json',final)
    continuity(s,final)
    clean_snapshot(final)
    assert identity()==last
    uid=json.loads((d/'initial.json').read_bytes())['uid']
    assert re.fullmatch('[a-f0-9-]{36}',uid)
    paths=ssh(worker,"sudo -n find /sys/fs/cgroup -type d -name '*"+uid.replace('-','_')+"*'").stdout
    assert not paths.strip()
    write(d/'retired.json',dict(uid=uid,pod_tree_absent=True,agent=last))
    assert not any(s['data'][k] for k in ('net_rules','file_rules','exec_rules')),'residual rules'
    assert not kub('get runtimesecuritypolicies -A -o name').strip()
def drive(slot,arm,case,pilot=True,extra=None,group=None):
    from controller import check_clock
    check_clock(private)
    assert time.time()-int((private/'latest').read_text())<3000
    group=group or ('calibration' if pilot else 'records')
    ledger=here/('pilots.jsonl' if pilot else 'ledger.jsonl')
    d=here/group/slot
    assert not d.exists()
    d.mkdir(parents=True)
    name='rgs-'+slot.lower()+'-'+secrets.token_hex(4)
    row=dict(series=here.name,slot=slot,name=name,reference=candidate['name'] if arm=='baseline' else 'revision',trial=secrets.token_hex(16),version=arm,condition=case)
    row.update(extra or {})
    if ledger.exists():
        assert not any(json.loads(line)['slot']==slot for line in ledger.read_text().splitlines()),'reserved slot'
    record(ledger,event='reserved',**row)
    write(d/'agent-before.json',select(arm))
    write(d/'before.json',clean())
    assert ssh(PILOT,'timedatectl show -p NTPSynchronized --value').stdout.strip()==b'yes'
    assert ssh(worker,'timedatectl show -p NTPSynchronized --value').stdout.strip()==b'yes'
    write(d/'trace-begin.json',capture(name,'open'))
    try:
        trial(row,d)
    finally:
        write(d/'trace-end.json',capture(name,'close'))
        extract(d,name)
        from controller import exported
        exported(d,case)
        teardown(d,name)
    assert (d/'agent-before.json').read_bytes()==(d/'agent-after.json').read_bytes()
    write(d/'SHA256SUMS',''.join(hashlib.sha256(p.read_bytes()).hexdigest()+'  '+p.name+'\n' for p in sorted(d.iterdir())).encode())
    record(ledger,event='sealed',digest=hashlib.sha256((d/'SHA256SUMS').read_bytes()).hexdigest(),**row)
if __name__=='__main__':
    assert sys.argv[1].startswith('pilot-')
    drive(*sys.argv[1:])
