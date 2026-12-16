"""Reconcile only the incomplete S-R2 qualification, offline and without credentials."""
import sys,datetime,statistics
from pathlib import Path
root=Path(__file__).resolve().parents[1]
n=root.parents[2]/'protocol'/root.name
sys.path.insert(0,str(n))
from controller import *
from reservation import check_history,checked_rate

def check(d):
    sp.run(['sha256sum','-c','--quiet','SHA256SUMS'],cwd=d,check=True)
    a=get(d/'agent-before.json')
    require(a==get(d/'agent-after.json') and a['ready'] and not a['restarts'],'agent')
    require(a['image']==AGENTS['baseline' if d.parent.name=='challenges' else 'revision'],'image')
    snapshots=[get(d/(k+'.json')) for k in ('before','after','after-stable')]
    for snap in snapshots:clean_snapshot(snap)
    for x,y in zip(snapshots,snapshots[1:]):continuity(x,y)
    uid=get(d/'initial.json')['uid']
    r=get(d/'retired.json')
    require(r['pod_tree_absent'] and r['uid']==uid and r['agent']==a,'retirement')
    tr=get(d/'trace-end.json')
    require(tr['boot']==snapshots[0]['boot']==get(root/'enrolled.json')['worker']['boot'],'boot')
    losses=[int(k) for item in tr['stats'] for k in re.findall(r'^(?:overrun|commit overrun|dropped events): (\d+)',item,re.M)]
    require(losses and len(losses)==3*len(tr['stats']),'loss accounting')
    return dict(folder=d.name,uid=uid,agent=a['uid'],trace_loss=sum(losses),clean_reads=3)

def describe(d):
    base=check(d)
    m=get(d/'initial.json')
    mode=get(d/'request.json')['mode']
    try:
        challenge(d,mode=='retry')
        verdict='confirmed'
    except ValueError as exc:
        require(str(exc)=='no parent conflict observed','other exception')
        verdict=str(exc)
    require(verdict==get(d/'outcome.json')['result'],'classification')
    lines=(d/'post-clean.log').read_text().splitlines()
    uid=m['uid']
    trace=get(d/'trace-end.json')['trace']
    groups=[(int(re.search(' id=(\\d+) ',l)[1]),round(float(re.search(r' (\d+\.\d+): cgroup_mkdir:',l)[1])*1e9))
        for l in trace if 'cgroup_mkdir:' in l and uid.replace('-','_') in l]
    require(len(groups)==3,'unexpected fixture')
    (parent,created),(sandbox,sb),(leaf,app)=groups
    issued=get(d/'issuer.json')
    require(issued['uid']==uid and issued['verified'] and get(d/'verified.json')['verified'],'issuer record')
    w=rows(d/'witness.jsonl')
    calls=rows(d/'probe.jsonl')
    require(len(calls)==1000 and {x['id'] for x in calls}=={f"{w[0]['trial']}/{i:04d}/{port}" for i in range(500) for port in (32181,32182)},'workload')
    rx=[x['id'] for x in w[1:]]
    active=get(d/'retry-P.json') if (d/'retry-P.json').exists() else {}
    ids=[int(re.search(r'leaf=(\d+)',l)[1]) for l in lines if 'startup plan' in l]
    return dict(**base,name=m['name'],mode=mode,dispatch=m.get('fixture_dispatch_utc','unscheduled'),
        parent=parent,sandbox=sandbox,probe=leaf,parent_ns=created,sandbox_ns=sb,probe_ns=app,
        parent_plans=ids.count(parent),current_generation=active.get('metadata',{}).get('generation'),
        policy_status_conflicts=sum('update RuntimeSecurityPolicy enforcement status' in l and 'object has been modified' in l for l in lines),
        pod_annotation_conflicts=sum('annotate target pod enforcement readiness' in l and 'object has been modified' in l for l in lines),
        derivation_errors=sum('hash(P_received)' in l for l in lines),calls=len(calls),
        witness_32181=sum(x['port']==32181 for x in w[1:]),witness_32182=sum(x['port']==32182 for x in w[1:]),
        receive_difference=len(set(rx)^{x['id'] for x in calls if x['connect_errno']==0}),duplicates=len(rx)-len(set(rx)),
        result=verdict)
def main(out):
    require(__debug__ and not any((root/k).exists() for k in ('records','ledger.jsonl','qualified.json','freeze.sha256','calibration')),'not a formal run')
    for f,h in get(n/'checks/generated.json').items():require(sha(root/f)==h,f)
    cs=[]
    for i in [2,3,4,8]:
        d=root/'controls'/('sc%02d'%i)
        x=check(d)
        info=get(d/'check.json')
        require((info['exec_count'],info['receipts'])==((1,1000) if i==3 else (0,0)),'control')
        require(len(rows(d/'witness.jsonl'))==info['receipts']+1,'receiver')
        cs.append(dict(**x,**info))
    d=root/'controls/sc02'
    t=get(d/'trusted.json')
    require(t['errno']==1 and int(get(d/'provisional.json')['data']['configs'][str(t['leaf'])]['value'][6],0)==1,'provisional')
    require(any('tid='+str(t['tid'])+' ' in l and 'decision=1 mode=1' in l for l in (d/'agent.log').read_text().splitlines()),'verdict')
    wrong=get(root/'controls/sc08/challenge.json')
    require(wrong['verified'] and wrong['observed_uid']!=wrong['authorized_uid'],'UID')
    ds=sorted([describe(d) for d in (root/'challenges').iterdir()],key=lambda x:x['parent_ns'])
    require(len(ds)==38 and len({r['uid'] for r in cs+ds})==42,'count')
    require([r['folder'] for r in ds if r['result']=='confirmed']==['disappearance'],'SC09')
    require(len({r['agent'] for r in ds})==1,'agent turnover')
    t=get(root/'reservation.json')
    require(str(checked_rate(get(root/'prices.json')))==t['rate'],'price')
    p=get(root/'power.json')
    s=get(root/'status.json')
    cost=check_history(t,[],p,s)
    require(s['states']['runtimeguard-worker-b']==['PowerState/deallocated'],'B')
    restore=get(root/'restored.json')
    require(restore['runtimeclass_removed'] and restore['config']['config']==get(root/'runtime.json')['initial'],'restore')
    clean_snapshot(get(root/'restore-check.json')['clean'])
    out.mkdir(parents=True,exist_ok=True)
    for name,items in [('controls',cs),('fixtures',ds)]:
        with (out/(name+'.csv')).open('w',newline='') as f:
            w=csv.DictWriter(f,fieldnames=items[0],lineterminator='\n')
            w.writeheader();w.writerows(items)
    summary=dict(controls=len(cs),fixtures=len(ds),disappearance=sum(r['mode']=='disappearance' for r in ds),
        scheduled=sum(r['dispatch']!='unscheduled' for r in ds),derivation_mismatches=[r['name'] for r in ds if r['derivation_errors']],
        qualified=False,pilots=0,formal=0,planned=120,seconds_through_final_read=round(datetime.datetime.fromisoformat(s['utc']).timestamp()-t['epoch'],2),
        compute_usd_upper_estimate=round(float(cost),4),trace_loss=sum(x['trace_loss'] for x in cs+ds),
        **{k:sum(r[k] for r in ds) for k in ['calls','witness_32181','witness_32182','receive_difference','duplicates','pod_annotation_conflicts','policy_status_conflicts']})
    data=json.dumps(summary,indent=2,sort_keys=True)+'\n'
    (out/'summary.json').write_text(data)
    print(data)
if __name__=='__main__':main(Path(sys.argv[1]))
