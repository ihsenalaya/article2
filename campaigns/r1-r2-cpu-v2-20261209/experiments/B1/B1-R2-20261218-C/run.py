from orchestrate import *
from qualify import wait_for
from policy_s import get,rows
import datetime,re,b1model
def record(p,**fields):
    with p.open('a') as f:
        line=json.dumps(dict(utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),**fields))
        f.write(line+'\n');f.flush();os.fsync(f.fileno())
        print(line,flush=True)
def node_agent_log(seconds):
    """The agent log of the last `seconds` from every log file of the node (survives kubelet rotation)."""
    out=ssh(worker,'sudo -n python3 -B '+base+'/worker.py agentlog '+str(int(seconds))).stdout
    assert out.strip(),'empty agent log'
    return out
def extract(d,name,config):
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
    if config in b1model.RG_CONFIGS:
        logs=node_agent_log(300)
        write(d/'agent.log',b''.join(line for line in logs.splitlines(True) if name.encode() in line or uid.encode() in line or line.startswith(b'R key ')))
def exported(d,config,kind,plan):
    """Every file the audit needs must exist, be non-empty and (JSON) parse before the Pod and its namespace are deleted."""
    files=('slot.json setup.json initial.json fixture.json namespace-ready.json config.json before.json status.json events.json pod-before.json pod-after.json ops.jsonl api.jsonl end.json complete.json '
           'bpf-start.json bpf-end.json agent-before.json D-start.json D-final.json P-start.json P-final.json evidence.jsonl agent.log maps-start.json maps-end.json cpu-load-start.json cpu-load-end.json '
           'counters-idle.json counters-start.json counters-end.json counters-settled.json').split()
    for w in plan['windows']:files+=['T-%s.json'%w,'V-%s.json'%w]
    if kind=='attribution':files+=['trace-trace.jsonl','trace-trace-meta.json']
    if plan['device']=='wrapper':files+=['cmd-load.out']
    if plan['trigger']=='host':files+=['gate-gate.json']
    for f in files:
        p=d/f
        require(p.is_file() and p.stat().st_size>0 and not p.is_symlink(),'hold before deletion: '+f)
        if f.endswith('.json'):get(p)
        if f.endswith('.jsonl') and not f.startswith('trace-'):rows(p)
def teardown(d,name,config):
    initial=json.loads((d/'initial.json').read_bytes()) if (d/'initial.json').is_file() else None   # absent if the Pod was never created
    if kub('get namespace run-'+name+' --ignore-not-found -o name').strip():
        retire(name)
        wait_for(lambda:not kub('get namespace run-'+name+' --ignore-not-found -o name').strip(),45,'namespace deletion')
    time.sleep(2.2)
    first=json.loads((d/'before.json').read_bytes())
    report=kub('-n aiops-system get runtimeplacementevidence '+name+' --ignore-not-found -ojson')
    if report:
        if initial:assert json.loads(report)['status']['podUID']==initial['uid']
        write(d/'T-last.json',report)
        kub('-n aiops-system delete runtimeplacementevidence '+name+' --wait=true --timeout=12s')
    s=snapshot()
    write(d/'after.json',s)
    last=identity()
    write(d/'agent-after.json',last)
    continuity(first['maps'],s)
    clean_snapshot(s)
    time.sleep(2.1)
    final=snapshot()
    write(d/'after-stable.json',final)
    continuity(s,final)
    clean_snapshot(final)
    assert identity()==last
    assert not any(s['data'][k] for k in ('net_rules','file_rules','exec_rules')),'residual rules'
    uid=initial['uid'] if initial else None
    if uid:
        assert re.fullmatch('[a-f0-9-]{36}',uid)
        paths=ssh(worker,"sudo -n find /sys/fs/cgroup -type d -name '*"+uid.replace('-','_')+"*'").stdout
        assert not paths.strip()
    write(d/'retired.json',dict(uid=uid,pod_tree_absent=True,agent=last))
    assert not kub('get runtimesecuritypolicies -A -o name').strip()
def drive(slot,arm,mode,pilot=True,extra=None,group=None):
    """One B1 slot. `mode` is the level of the slot (L1..L8, M, A1..A3); the bench (one agent, 2 vCPU) does not change between slots."""
    from controller import check_clock
    check_clock(private)
    assert time.time()-int((private/'latest').read_text())<3000
    config=b1model.CONFIGS[0];level=mode;app=extra['app'];kind=extra['kind']
    assert app==b1model.APP and kind in b1model.KIND and extra['agent_mode'] in b1model.MODES
    group=group or ('calibration' if pilot else 'records')
    ledger=here/('pilots.jsonl' if pilot else 'ledger.jsonl')
    d=here/group/slot
    assert not d.exists()
    d.mkdir(parents=True)
    name='rgs-'+slot.lower()+'-'+secrets.token_hex(4)
    row=dict(series=here.name,slot=slot,name=name,reference=arm,trial=secrets.token_hex(16),version=arm,condition=level,config=config)
    row.update(extra or {})
    if ledger.exists():
        assert not any(json.loads(line)['slot']==slot for line in ledger.read_text().splitlines()),'reserved slot'
    record(ledger,event='reserved',**row)
    if identity()['image']!=images[arm+'-agent']:                       # first slot of a unit that runs another agent (unit boundary): the agent is switched, the switch is recorded
        record(here/'ledger-switch.jsonl',event='agent-switch',slot=slot,arm=arm,frm=identity()['image'])
        select(arm,'b1')
    state=bench(arm)                    # the bench is in its frozen state: user space on 2 CPUs, the agent of the unit, no residual policy
    write(d/'config.json',state)
    write(d/'agent-before.json',identity())
    before=clean()
    before['maps']=rg_clean()
    before['pods']=tool_pods_on_worker()
    write(d/'before.json',before)
    assert ssh(PILOT,'timedatectl show -p NTPSynchronized --value').stdout.strip()==b'yes'
    assert ssh(worker,'timedatectl show -p NTPSynchronized --value').stdout.strip()==b'yes'
    failure=None
    try:
        trial(row,d)
    except Exception as e:
        failure=type(e).__name__+': '+str(e)[:300]
    finally:
        try:extract(d,name,config)
        except Exception as e:failure=(failure or 'trial ended')+' | extract '+type(e).__name__+': '+str(e)[:200]
        try:
            plan=b1model.slot_plan(kind,level,int(extra['rate']))
            exported(d,config,kind,plan)
        except Exception as e:failure=(failure or 'trial ended')+' | '+str(e)[:200]
        teardown(d,name,config)   # always: a failed slot must leave the bench clean before the next one
    if failure:write(d/'failure.json',dict(error=failure))
    write(d/'SHA256SUMS',''.join(hashlib.sha256(p.read_bytes()).hexdigest()+'  '+p.name+'\n' for p in sorted(d.iterdir())).encode())
    record(ledger,event='sealed',digest=hashlib.sha256((d/'SHA256SUMS').read_bytes()).hexdigest(),**row)
if __name__=='__main__':
    assert sys.argv[1].startswith('pilot-') or sys.argv[1].startswith('RP-')
    drive(*sys.argv[1:])
