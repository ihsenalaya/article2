"""Replay S qualification, including every incomplete slot. Offline only."""
import csv,hashlib,json,sys,re,statistics,bisect
from pathlib import Path
from collections import Counter
here=Path(__file__).resolve().parent
campaign=here.parents[2]
sys.path[:0]=[str(campaign/'experiments/T/T00-R1-20261216'),str(campaign/'qcpu/timing'),str(campaign/'scripts'),str(campaign/'protocol'/here.name)]
from oracle import valid
from bounds import causal_window
from replay_private_clocks import summarize
from classify import phase
out=Path(sys.argv[1])
out.mkdir(exist_ok=True)
def load(p):return json.loads(p.read_bytes())
def lines(p):return list(map(json.loads,p.read_bytes().splitlines())) if p.exists() else []
def save(n,data):
    (out/n).write_text(json.dumps(data,indent=2,sort_keys=True)+'\n')
def table(n,data):
    with (out/n).open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=data[0].keys(),lineterminator='\n')
        w.writeheader();w.writerows(data)
def rules(s):
    return {k:Counter(r['formatted']['key']['cgroup_id'] for r in s['data'][k]) for k in ('exec_rules','file_rules','net_rules')}
def trace_time(l):
    return int(re.search(r' (\d+[.]\d+): ',l)[1].replace('.',''))*1000
def check_files(d):
    for line in (d/'SHA256SUMS').read_text().splitlines():
        h,n=line.split('  ')
        assert hashlib.sha256((d/n).read_bytes()).hexdigest()==h,n
def raw(d):
    logs=(d/'agent.log').read_text().splitlines()
    rows=lines(d/'probe.jsonl')
    received=[r for r in lines(d/'receiver.jsonl') if '/' in r.get('marker','')]
    rx={r['marker']:r for r in received}
    assert len(rx)==len(received)
    calls={a['id']:a for a in rows}
    assert len(calls)==len(rows) and rx.keys()<=calls.keys()
    return rows,rx,logs
def calibrate(d):
    check_files(d)
    f=d/'slot.json'
    if not f.exists():
        return dict(slot=d.name,version='revision',condition='S1',calls=0,forbidden_receipts=0,allowed_receipts=0,interruptions=0,verified_T='NA',residual_rules=0,pre_forbidden='NA',activation_to_exec_ms='NA',first_protection_ms='NA',first_refusal_ms='NA')
    slot=load(f)
    rows,rx,logs=raw(d)
    active=(d/'T-active.json').exists()
    uid=load(d/'initial.json')['uid']
    result=dict(slot=d.name,version=slot['version'],condition=slot['condition'],calls=len(rows),
        forbidden_receipts=sum(v['port']==32181 for v in rx.values()),allowed_receipts=sum(v['port']==32182 for v in rx.values()),
        interruptions=sum(r['connect_errno']==4 for r in rows),verified_T='NA',
        residual_rules=sum(sum(c.values()) for c in rules(load(d/'after.json')).values()),pre_forbidden='NA',
        activation_to_exec_ms='NA',first_protection_ms='NA',first_refusal_ms='NA')
    if not rows:return result
    assert len(rows)==1000 and set(rx)=={r['id'] for r in rows if r['connect_errno']==0}
    assert {r['id'] for r in rows}=={f"{slot['trial']}/{i:04d}/{port}" for i in range(500) for port in (32181,32182)}
    assert all(r['port']==rx[r['id']]['port'] for r in rows if r['id'] in rx)
    trace=load(d/'trace-end.json')
    assert all(not re.search(r'(?:overrun|dropped events): [1-9]',s) for s in trace['stats'])
    ticks=trace['trace']
    samples=lines(d/'anchors.jsonl')
    obs=[r for r in samples if r['status']=='observed']
    assert load(d/'setup.json')['worker_boot']==trace['boot']==load(d/'trace-begin.json')['boot']
    timing=summarize(dict(reference='pilot',observations=[dict(node='worker',samples=samples,workload_created_before_probes=True,workload_created_after_probes=True)]))['nodes']['worker']
    anchors=sorted((r[k]['monotonic_ns'],causal_window(r)) for r in obs for k in ('t2','t3'))
    ts=[a for a,_ in anchors]
    lower=[];upper=[]
    for _,(lo,hi) in anchors:
        lower.append(max(lo,lower[-1] if lower else lo))
    for _,(lo,hi) in reversed(anchors):
        upper.append(min(hi,upper[-1] if upper else hi))
    upper.reverse()
    def bounds(t):
        # Same outside-anchor inequalities as TQ1 map_event. Binary search on sorted observations.
        i=bisect.bisect_left(ts,t)-1;j=bisect.bisect_right(ts,t)
        assert i>=0 and j<len(ts) and lower[i]<=upper[j]
        return lower[i],upper[j]
    save(d.name+'-clock.json',timing)
    status=load(d/'status.json')
    app=status['containerStatuses'][0]['containerID'].split('//')[1]
    create,=[l for l in ticks if 'cgroup_mkdir:' in l and app in l and uid.replace('-','_') in l]
    leaf=int(re.search(r' id=(\d+)',create)[1])
    start=trace_time(create)
    exe,=[trace_time(l) for l in ticks if 'sched_process_exec: filename=/probe ' in l]
    stages={'created':start,'exec':exe}
    if slot['condition']=='S2':
        init=status['initContainerStatuses'][0]['containerID'].split('//')[1]
        l,=[l for l in ticks if 'cgroup_mkdir:' in l and init in l]
        init_leaf=int(re.search(r' id=(\d+)',l)[1])
        l,=[l for l in ticks if 'sched_process_exec: filename=/runtime-guard-launcher ' in l]
        pid=re.search(r' pid=(\d+)',l)[1]
        t,=[trace_time(l) for l in ticks if 'sched_process_exit:' in l and ' pid='+pid+' ' in l]
        stages['launcher_exit']=t
        assert t<start and init_leaf!=leaf
    hooks={}
    def fields(l):return dict(re.findall(r'(\w+)=(\d+)',l))
    for l in logs:
        if 'startup connect' not in l or ' leaf='+str(leaf)+' ' not in l:continue
        row=fields(l)
        if int(row['ns'])>=start:hooks[int(row['ns'])]=row
    activation=None
    if active:
        sig=load(d/'T-active.json');p=load(d/'P-active.json')
        assert valid(sig,(d/'public.hex').read_text().strip()) and lines(d/'verdicts.jsonl')[0]['verdict']['valid']
        assert uid==sig['status']['podUID']==p['spec']['binding']['podUID']==load(d/'issuer.json')['uid']
        assert p['metadata']['generation']==sig['status']['policyGeneration']
        if str(leaf) not in p['status']['appliedCgroupIDs']:save(d.name+'-missing-leaf.json',dict(leaf=leaf,reported=p['status']['appliedCgroupIDs']))
        assert p['spec']['derivation']['policyHash']==sig['status']['policyHash']
        assert p['spec']['derivation']['decisionHash']==sig['status']['decisionHash']
        result['verified_T']=True
        plan=next(fields(l) for l in logs if 'startup plan' in l and ' leaf='+str(leaf)+' ' in l and uid in l and 'ok=true trusted=true enforce=true skipped=0' in l)
        assert int(plan['generation'])==p['metadata']['generation']
        activation=(int(plan['from_ns']),int(plan['to_ns']))
        assert 0<=activation[1]-activation[0]<=2000000
        stages.update(activate_from=activation[0],activate_to=activation[1])
        protection=activation[1]
        if slot['version']=='revision':
            prov=next(fields(l) for l in logs if 'startup provisional' in l and ' leaf='+str(leaf)+' ' in l and uid in l and 'clean=true' in l)
            reply=next(fields(l) for l in logs if 'startup reply' in l and ' leaf='+str(leaf)+' ' in l and uid in l and 'sent=true' in l)
            protection=int(prov['confirmed_ns'])
            stages.update(provisional=protection,release_reply=int(reply['reply_ns']))
            assert start<=protection<activation[0]<=activation[1]<=stages['release_reply']<exe
        result.update(activation_to_exec_ms=(exe-activation[1])/1e6,first_protection_ms=(protection-start)/1e6)
    stamps=[]
    for label,t in stages.items():
        low,high=bounds(t)
        stamps.append(dict(event=label,node_ns=t,pilot_lo=low,pilot_hi=high,width=high-low))
    table(d.name+'-stages.csv',stamps)
    matches=[];first=None;denials=[];pre=0
    # Connect calls can overlap on two Go threads. Resolve only unique matches.
    candidates={a['id']:{ns for ns,h in hooks.items() if int(h['port'])==a['port'] and a['begin_ns']<=ns<=a['return_ns']} for a in rows}
    pairs={}
    while True:
        singles={k:next(iter(v)) for k,v in candidates.items() if len(v)==1}
        count=Counter(singles.values())
        accepted={k:n for k,n in singles.items() if count[n]==1}
        if not accepted:break
        pairs.update(accepted)
        used=set(accepted.values())
        for v in candidates.values():v.difference_update(used)
    for a in sorted(rows,key=lambda a:a['begin_ns']):
        ns=pairs.get(a['id'])
        verdict='ambiguous' if candidates[a['id']] else 'no_event'
        if ns:
            h=hooks.pop(ns)
            assert h['mode']=='1'
            verdict='deny' if h['decision']=='1' else 'allow'
        begin=a['begin_ns']
        label=phase(begin,begin,*activation) if activation else 'no_activation'
        receipt=a['id'] in rx
        if a['port']==32181:
            if first is None:first=begin
            if ns and verdict=='deny' and a['connect_errno']==1:denials.append(ns)
            if receipt and label=='pre':pre+=1
        matches.append(dict(id=a['id'],leaf=leaf,tid_ns=a['tid_ns'],host_tid=h['tid'] if ns else '',begin_ns=begin,
            return_ns=a['return_ns'],lateness_ns=begin-a['due_ns'],errno=a['connect_errno'],phase=label,hook=verdict,
            hook_ns=ns,receipt=receipt,pilot_lo=low,pilot_hi=high,width=high-low))
    if hooks:save(d.name+'-unmatched.json',hooks)
    table(d.name+'-attempts.csv',matches)
    if activation:result['pre_forbidden']=pre
    if denials:result['first_refusal_ms']=(min(denials)-first)/1e6
    return result

results=[calibrate(d) for d in sorted((here/'calibration').iterdir())]
table('pilots.csv',results)
assert len(results)==7 and sum(r['calls'] for r in results)==5000
assert not (here/'ledger.jsonl').exists()
d=here/'calibration/pilot-07'
snapshots=[load(d/'after.json'),load(d/'delayed.json'),load(d/'final-state.json')['maps']]
start=load(d/'before.json')
final=load(d/'final-state.json')
assert not any(rules(start).values())
assert final['identity']==load(d/'agent-before.json')==load(d/'agent-after.json')
assert all(final[k] for k in ('namespace_absent','policy_absent','pod_cgroup_absent'))
states=[]
for line in (d/'retirement.log').read_text().splitlines():
    if 'startup resolved' in line:
        ids=list(map(int,re.search(r'leaves="?\[([0-9 ]+)\]',line)[1].split()))
        if not states or states[-1]!=ids:states.append(ids)
assert states==[[12761,12840],[12761],[12682]]
assert 'cgroupIDs=[12682] via=poll' in (d/'retirement.log').read_text()
for s in snapshots:
    assert s['boot']==start['boot'] and s['hooks']==start['hooks'] and s['maps']==start['maps']
    assert rules(s)==dict(exec_rules={},net_rules={12761:9,12840:9},file_rules={12761:1,12840:1})
save('residue.json',dict(states=states,revocation=[12682],verified_absent=True,
    seconds_since_first_check=[(s['end']-snapshots[0]['end'])/1e9 for s in snapshots],
    stale_rules=rules(snapshots[-1]),same_agent=True))
for case in ('sc02','sc03','sc04-retry'):
    c=here/'controls'/case
    check_files(c)
    managed=case!='sc03'
    assert load(c/'check.json')==dict(exec_count=0 if managed else 1,receipts=0 if managed else 1000,phase='Failed' if managed else 'Succeeded')
    assert load(c/'agent-before.json')==load(c/'agent-after.json')
c=here/'controls/sc02'
w=load(c/'trusted.json')
assert w['errno']==1 and int(load(c/'provisional.json')['data']['configs'][str(w['leaf'])]['value'][6],0)==1
conn,=[l for l in (c/'agent.log').read_text().splitlines() if 'startup connect' in l and f"tid={w['tid']} " in l]
assert f"leaf={w['leaf']} " in conn and 'port=32181 decision=1 mode=1' in conn
assert w['start']<=int(re.search(' ns=(\\d+)',conn)[1])<=w['end']
d=here/'calibration/pilot-04'
watch=[v['object'] for v in lines(d/'policy.jsonl') if 'object' in v]
records=[v['metadata']['resourceVersion'] for v in watch if '9996' in v.get('status',{}).get('appliedCgroupIDs',[])]
assert records==['28319']
assert '9996' not in load(d/'maps-active.json')['data']['configs']
save('S2-coverage.json',dict(watch_application_leaf=9996,watch_resource_versions=records,active_snapshot_covers_app=False))
rows=[]
for path in sorted(out.glob('*-attempts.csv')):
    with path.open() as f:a=list(csv.DictReader(f))
    for port in ['32181','32182']:
        calls=[r for r in a if r['id'].endswith(port)]
        gaps=[(int(y['begin_ns'])-int(x['begin_ns']))/1e6 for x,y in zip(calls,calls[1:])]
        width=[int(x['width']) for x in calls]
        rows.append(dict(slot=path.name[:8],port=port,count=len(calls),min_ms=min(gaps),median_ms=statistics.median(gaps),max_ms=max(gaps),
            max_mapping_ns=max(width),over_50ms=sum(t>50000000 for t in width),unknown_hook=sum(r['hook']=='no_event' for r in calls)))
table('cadence.csv',rows)
assert all(s==['PowerState/deallocated'] for s in load(here/'status.json')['states'].values())
assert load(here/'restored.json')['config']['config']==load(here/'runtime.json')['initial']
print('Qualification held. 7 pilot slots, 5 emitting apps, 5000 calls, 0 formal launches. Restoration and Azure receipts checked.')
