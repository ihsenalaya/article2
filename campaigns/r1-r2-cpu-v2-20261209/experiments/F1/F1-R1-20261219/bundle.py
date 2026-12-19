"""F1 public archive replay. No Azure access, privileged operations or network calls."""
import argparse, csv, json, statistics, collections
from pathlib import Path
import timing, plan, verify, f1_analysis
from progress import table,closed
from attribution import attribution
from verify import need,get,sha,digest
ROOT=Path(__file__).resolve().parent
A='runtimeguard-worker-a'
ROLES={A,'runtimeguard-control-plane','runtimeguard-pilot'}
def reservation(s):
    logs=[json.loads(line) for line in (s/'power.jsonl').read_bytes().splitlines()]
    first,last=logs[0],logs[-1]
    lease,=[r for r in logs if r.get('reservation')=='F1']
    need(first['session']==s.name and set(first['initial'].values())=={'VM deallocated'}
         and set(lease['roles'])==ROLES,'reservation')
    need(set(last['confirmed'])==ROLES and set(last['confirmed'].values())=={'PowerState/deallocated'}
         and last['totals']['pending'] is None and last['elapsed']<=lease['limit'] and
         all(r['views']['runtimeguard-worker-b']=='VM deallocated' for r in logs if 'views' in r),'Azure release')
    restored=any(r.get('action')=='restore' and r['rc']==0 for r in logs)
    held=(s/'hold.json').exists()
    if (s/'restored.json').exists():
        check=get(s/'restored.json')
        need(restored and all(check.get(n) for n in (A,'runtimeguard-pilot')),'staging cleanup')
    if (s/'preflight.json').exists():
        pre=get(s/'preflight.json')
        snap=pre['baseline']
        hosts=pre['hosts']
        need(restored and check['unchanged'] and check['baseline']==snap
             and check['cluster']==pre['cluster'],'restore identity')
        need(pre['worker_boot']==hosts[A]['boot']==snap['worker_boot']==pre['cluster']['node']['bootID']
             and pre['pilot_boot']==hosts['runtimeguard-pilot']['boot']
             and pre['kernel']==snap['kernel']==hosts[A]['kernel']
             and snap['cpu']==list(range(8)) and snap['online']=='0-7' and snap['stats_sysctl']=='0'
             and not snap['groups'] and not snap['f1_programs'] and set(snap['hooks'])=={'lsm_exec','lsm_file_open','lsm_connect'},
             'worker')
        timing.check_burst(s,'admission',pre['worker_boot'],pre['pilot_boot'])
        need(timing.check_burst(s,'closure',pre['worker_boot'],pre['pilot_boot'])==check['clock'],'time of closure')
    elif not held:raise ValueError('no enrollment or explanation')
    return dict(session=s.name,opened=first['utc'],released=last['utc'],elapsed_s=last['elapsed'],
                restored=restored,held=held,deallocated=len(last['confirmed']),roles=sorted(ROLES),
                hourly=lease['hourly'],estimate_usd=float(lease['hourly'])*last['elapsed']/3600)

def replay_all(root):
    verify.builds()
    sessions=sorted((root/'sessions').glob('*'))
    bookings=[]
    for s in sessions:
        cost=reservation(s)
        if bookings:need(bookings[-1]['released']<cost['opened'],'overlap')
        bookings.append(cost)
    accepted={}
    data=collections.defaultdict(list)
    roster=[]
    trials=[]
    prior={}
    lineage=set()
    used=set()
    ends={}
    all_attempts=closed(root)
    need(set(all_attempts)==set((root/'sessions').glob('*/attempts/*')),'unclosed attempt')
    for d in all_attempts:
        req=get(d/'plan.json')
        s=d.parent.parent
        r=get(d/'result.json')
        phase=req['phase']
        key=(phase,req['block'])
        need(d.name==r['id']==req['id'] and key==(r['phase'],r['block']) and d.name not in used
             and req['cells']==verify.selection(*key) and r['status'] in {'accepted','excluded'},'attempt ledger')
        used.add(d.name)
        need(req['retry_of']==prior.pop(key,None),'retry lineage')
        roster.append(dict(session=s.name,attempt=d.name,phase=phase,block=req['block'],result=r['status'],
                           retry_of=req['retry_of'],reason=r.get('reason'),start=req['start_utc'],end=r['utc'],
                           path=(d/'raw.tar.gz').relative_to(root).as_posix(),sha256=digest(d/'raw.tar.gz')))
        v=verify.replay(d)
        if v is None:
            need(r['status']=='excluded' and r['reason'],'exclusion')
            prior[key]=d.name
            continue
        need(r['status']=='accepted' and v==get(d/'qualified.json')
             and r['completed']==sum(x['completed'] for x in v['rows']),'qualified block')
        pre=get(s/'preflight.json')
        boot=pre['worker_boot']
        for c in v['controls']:
            need(c['start_ns']>=ends.get(boot,0),'overlapping intervals')
            ends[boot]=c['end_ns']
            tag=(boot,c['cgroup'])
            need(tag not in lineage,'duplicate cgroup identity')
            lineage.add(tag)
        meta=dict(session=s.name,phase=phase,source=d.name)
        for k in ('controls','paths','clocks','kernel'):
            data[k].extend({**meta,**x} for x in v[k])
        if phase in ('pilot','diagnostic'):
            data['calibration'].extend({**meta,**x} for x in v['rows'])
        else:
            need(key not in accepted,'multiple accepted measurements')
            conf=get(s/'calibrated.json')
            ids=conf['attempts']
            need(len(ids)==2 and conf['utc']<=req['start_utc'] and all(
                any(a['session']==s.name and a['attempt']==x and a['phase']==q and a['result']=='accepted'
                    and a['end']<=conf['utc'] for a in roster) for x,q in zip(ids,('pilot','diagnostic'))),
                 'calibration order')
            accepted[key]=d.name
            data['environment'].append((pre['kernel'],pre['target_sha256'],pre['baseline']['cpu_model'],
                                        pre['baseline']['generator'],pre['baseline']['observer'],pre['cluster']['agent']['image']))
            if phase=='primary':
                need(req['block']==len(trials)//8+1,'primary order')
                trials.extend(v['rows'])
                data['attribution'].extend(attribution(d, v['controls']))
            elif phase=='profile':
                need(len(trials)==240,'profile order')
                data['profile'].extend({**meta,**x} for x in v['rows'])
    need(set(accepted)=={('primary',b) for b in range(1,31)}|{('profile',0)} and not prior,'missing position')
    need(len(set(data.pop('environment')))==1,'mixed measurement builds')
    return bookings,roster,data,trials

def build(root,dest):
    bookings,roster,data,trials=replay_all(root)
    dest.mkdir(parents=True,exist_ok=False)
    analysis=f1_analysis.analyze(trials,dest)
    table(dest/'reservations.csv',bookings)
    table(dest/'archives.csv',roster)
    for k,rows in data.items():table(dest/(k+'.csv'),rows)
    primary=[r for r in data['controls'] if r['phase']=='primary']
    clocks=[r for r in data['clocks'] if r['phase']=='primary']
    kernel=[r for r in data['kernel'] if r['phase']=='profile']
    need(len(primary)==240 and len(kernel)==32 and len(clocks)==90,'capture count')
    closing=dict(complete=True,missing=[],blocks=len(trials)//8,measurements=len(trials),archives=len(roster),
                 excluded=sum(r['result']=='excluded' for r in roster),
                 profile_measurements=len(data['profile']),calibration_measurements=len(data['calibration']),
                 attempted=sum(v['attempted'] for v in trials),completed=sum(v['completed'] for v in trials),
                 errors=sum(v['errors'] for v in trials),identity_checks=analysis['identities_checked'],
                 generated=sum(v['generated'] for v in primary),emitted=sum(v['emitted'] for v in primary),
                 dropped=sum(v['dropped'] for v in primary),inside=sum(v['inside'] for v in primary),
                 executions=sum(v['executions'] for v in primary),
                 clock_observations=sum(r['observed'] for r in clocks),
                 widest_anchor_ns=max(r['width_ns'] for r in clocks),
                 during=sum(r['during'] for r in clocks),estimate_usd=sum(q['estimate_usd'] for q in bookings))
    need(closing['attempted']==closing['completed']+closing['errors']==480000,'denominator')
    (dest/'closure.json').write_bytes(json.dumps(closing,allow_nan=False,indent=2,sort_keys=True).encode()+b'\n')
    return closing

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--root',type=Path,default=ROOT)
    p.add_argument('dest',type=Path)
    args=p.parse_args()
    print(json.dumps(build(args.root,args.dest),sort_keys=True))
