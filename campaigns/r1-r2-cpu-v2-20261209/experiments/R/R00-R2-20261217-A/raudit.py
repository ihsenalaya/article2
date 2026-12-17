"""Audit of one R slot. Offline, deterministic, public observations only (plus the vault for the issuer check).

Time domains: the grid client, the agent stage records and the map snapshots use the worker CLOCK_MONOTONIC; the request, the receiver, the
verifier and the collector use the pilot clock. A worker instant is bracketed on the pilot clock by the four-timestamp exchanges that
surround it (width at most BETWEEN_HOSTS_NS). Delays are therefore intervals, never points."""
import bisect,csv,json,re,subprocess as sp,sys
from pathlib import Path
from policy_s import require,get,rows,sha,clean_snapshot,continuity,ID
import rcfg
here=Path(__file__).resolve().parent
sys.path[:0]=[str(here.parents[2]/'scripts'),str(here.parents[2]/'qcpu/timing')]

KV=re.compile(r'(\w+)=("(?:[^"\\]|\\.)*"|\S+)')
def fields(line):
    out={}
    for k,v in KV.findall(line):
        out[k]=v[1:-1] if v.startswith('"') else v
    return out
def num(x):
    try:return int(x)
    except (TypeError,ValueError):return None

def bridge(d):
    """worker ns -> pilot interval, from the dense exchanges of the slot.

    `bound(ns)` encloses a worker instant between the last exchange before it and the first one after it. `strict=True` also enforces the
    inter-machine budget; it is required for every instant that enters a reported delay. The other attempts only decide on which side of
    the request an attempt lies, where a wider bracket only moves an attempt into the straddling class."""
    from bounds import causal_window
    anchors=rows(d/'anchors.jsonl')
    obs=sorted(((r[k]['monotonic_ns'],w) for r in anchors if r['status']=='observed' for k in ('t2','t3') for w in [causal_window(r)] if w),key=lambda z:z[0])
    require(len(obs)>=100,'missing time anchors')
    ts=[a for a,_ in obs]
    def bound(ns,strict=True):
        i=bisect.bisect_left(ts,ns-1000)-1;j=bisect.bisect_right(ts,ns+1000)
        require(0<=i<j<len(ts),'no clock bracket')
        lo,hi=obs[i][1][0],obs[j][1][1]
        require(hi>=lo,'clock mapping')
        if strict:require(hi-lo<=rcfg.BETWEEN_HOSTS_NS,'inter-machine budget')
        return lo,hi
    return bound,anchors

def agent_events(d,uid,name,leaf_ids):
    """Stage records of the slot from the agent log: R observation (via poll or watch), R leaf, R key, R publication, cgroup invalidation."""
    out=dict(observation=[],leaf=[],key=[],publication=[],invalidation=[])
    key='run-'+name+'/'+name
    for line in (d/'agent.log').read_text().splitlines():
        if line.startswith('R key '):
            f=dict(re.findall(r'(\w+)=(\S+)',line))
            if f.get('leaf') in leaf_ids:out['key'].append(f)
            continue
        f=fields(line)
        msg=f.get('msg')
        if msg=='R observation' and f.get('policy')==key:out['observation'].append(f)
        elif msg=='R leaf' and f.get('policy')==key:out['leaf'].append(f)
        elif msg=='R publication' and f.get('policy')==key:out['publication'].append(f)
        elif msg=='cgroup invalidation' and f.get('policy')==key:out['invalidation'].append(f)
    return out

def interval_ms(lo,hi):return [round(lo/1e6,3),round(hi/1e6,3)]

def audit(d,out,private=None):
    out.mkdir(parents=True,exist_ok=True)
    slot=get(d/'slot.json');setup=get(d/'setup.json')
    require(slot['series']==ID and slot['slot'] in (d.name,d.name.split('-r')[0]),'wrong acquisition')
    sp.run(['sha256sum','-c','--quiet','SHA256SUMS'],cwd=d,check=True)
    require(not (d/'failure.json').exists(),'incomplete pilot: '+get(d/'failure.json')['error'][:160] if (d/'failure.json').exists() else '')
    require(get(d/'complete.json')['ok'] and get(d/'end.json')['alive'],'incomplete pilot')
    a=get(d/'agent-before.json')
    require(a==get(d/'agent-after.json') and a['ready'] and not a['restarts'],'agent changed during the window')
    pb,pa=get(d/'pod-before.json'),get(d/'pod-after.json')
    require(not pa.get('unavailable') and pb==pa,'pod changed during the window')
    pre=get(d/'before.json');post=get(d/'after.json');stable=get(d/'after-stable.json')
    clean_snapshot(pre);clean_snapshot(post);clean_snapshot(stable)
    mb,ma=get(d/'maps-before.json'),get(d/'maps-after.json')
    continuity(pre,mb);continuity(mb,ma);continuity(ma,post)
    # --- grid and receiver
    grid=rows(d/'grid.jsonl')
    attempts=sorted((r for r in grid if r['kind']=='attempt'),key=lambda r:r['i'])
    require([r['i'] for r in attempts]==list(range(rcfg.SAMPLES)) and sum(1 for r in grid if r['kind']=='end')==1,'grid incomplete')
    command=next(r for r in grid if r['kind']=='command')
    receiver=rows(d/'receiver.jsonl')
    prefix=get(d/'slot.json')['trial'][:12]
    received={r['marker']:r for r in receiver if r.get('marker','').startswith('rgr-'+prefix+'-')}
    require(len(received)==sum(1 for r in receiver if r.get('marker','').startswith('rgr-'+prefix+'-')),'witness mismatch')
    for r in attempts:
        r['received']=r['marker'] in received
        require(r['ok']==r['received'],'witness mismatch')
        require(r['ok'] or r['errno'] in (1,110,111,113,0),'witness mismatch: errno '+str(r['errno']))
    # --- request
    revoke=get(d/'revoke.json')
    require(revoke['rc']==0,'revocation request failed')
    bound,anchors=bridge(d)
    first_due=attempts[0]['due']
    for r in attempts:
        r['lo'],r['hi']=bound(r['start'],False)[0],bound(r['end'],False)[1]
    request_begin,request_end=revoke['request_begin'],revoke['request_end']
    pre_attempts=[r for r in attempts if r['hi']<request_begin]
    post_attempts=[r for r in attempts if r['lo']>request_end]
    straddle=[r for r in attempts if r not in pre_attempts and r not in post_attempts]
    require(len(pre_attempts)>=rcfg.MIN_PRE_ALLOWED and all(r['ok'] for r in pre_attempts),'baseline not allowed')
    ok_after=[r for r in post_attempts if r['ok']]
    denied=[r for r in post_attempts if not r['ok'] and r['errno']==1]
    other=[r for r in post_attempts if not r['ok'] and r['errno']!=1]
    first_denied=denied[0] if denied else None
    if first_denied:
        require(not any(r['ok'] for r in post_attempts if r['i']>first_denied['i']),'allowed attempt after a denied attempt')
    last_success=max((r for r in attempts if r['ok'] and (not first_denied or r['i']<first_denied['i'])),key=lambda r:r['i'])
    for r in (last_success,first_denied):
        if r:
            lo_,hi_=bound(r['start'])[0],bound(r['end'])[1]   # strict: the budget applies to every instant of a reported delay
            r['lo'],r['hi']=lo_,hi_
    # --- agent stage records
    uid=get(d/'initial.json')['uid']
    p_before=get(d/'P-before.json')
    leaf_ids=[str(i) for i in p_before['status']['appliedCgroupIDs']]
    events=agent_events(d,uid,slot['name'],leaf_ids)
    obs=[e for e in events['observation'] if num(e.get('observed_ns'))]
    stage={}
    if first_denied:
        require(obs,'stage record missing: R observation')
        seen=min(obs,key=lambda e:int(e['observed_ns']))
        stage['observed']=int(seen['observed_ns']);stage['via']=seen.get('via')
        leaf_rows=[e for e in events['leaf'] if num(e.get('clean_ns'))]
        keys=[e for e in events['key'] if num(e.get('to_ns'))]
        require(leaf_rows or keys,'stage record missing: R leaf or R key')
        if leaf_rows:
            stage['revoke_begin']=min(int(e['from_ns']) for e in leaf_rows);stage['revoke_end']=max(int(e['clean_ns']) for e in leaf_rows)
        if keys:
            stage['map_begin']=min(int(e['from_ns']) for e in keys);stage['map_end']=max(int(e['to_ns']) for e in keys)
    # --- timeline table
    table=[dict(stage='request_begin',worker_ns='',pilot_low=request_begin,pilot_high=request_begin,width_ns=0),
           dict(stage='request_end',worker_ns='',pilot_low=request_end,pilot_high=request_end,width_ns=0)]
    for k,v in sorted(stage.items(),key=lambda z:z[1] if isinstance(z[1],int) else 0):
        if isinstance(v,int):
            lo,hi=bound(v);table.append(dict(stage=k,worker_ns=v,pilot_low=lo,pilot_high=hi,width_ns=hi-lo))
    for name,r in (('last_success',last_success),('first_denied',first_denied)):
        if r:table.append(dict(stage=name,worker_ns=r['start'],pilot_low=r['lo'],pilot_high=r['hi'],width_ns=r['hi']-r['lo']))
    with (out/'timeline.csv').open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=['stage','worker_ns','pilot_low','pilot_high','width_ns'],lineterminator='\n');w.writeheader();w.writerows(table)
    with (out/'attempts.csv').open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=['i','due','start','end','errno','ok','received','lo','hi','marker'],lineterminator='\n',extrasaction='ignore')
        w.writeheader();w.writerows(attempts)
    delays={}
    def span(label,lo,hi):delays[label]=interval_ms(lo-request_end,hi-request_begin)
    if first_denied:
        span('first_denied',first_denied['lo'],first_denied['hi'])
        span('last_success',last_success['lo'],last_success['hi'])
        for k in ('observed','revoke_begin','revoke_end','map_begin','map_end'):
            if k in stage:lo,hi=bound(stage[k]);span(k,lo,hi)
    # --- verifier and evidence
    verdicts=rows(d/'verdicts.jsonl')
    old={v['label']:v for v in verdicts if v['label'].startswith('old-') and 'verdict' in v}
    later=[v for v in verdicts if v['label']=='later' and 'verdict' in v]
    before=next(v for v in verdicts if v['label']=='before')
    require(before['rc']==0 and before['verdict']['valid'] is True and before['verdict']['authorized_and_compliant'] is True,'verifier: baseline')
    report=None
    if (d/'T-after.json').exists():
        t=get(d/'T-after.json')['status']
        report=dict(sequence=t['evidenceSequence'],authorization_state=t.get('authorizationState'),revoked_at=t.get('revokedAt'),
                    last_authorization_sync=t.get('lastAuthorizationSync'),conformance=t.get('conformance'))
    post_verdict=None
    if later:
        v=later[0]['verdict'];post_verdict=dict(valid=v['valid'],authorized_and_compliant=v['authorized_and_compliant'],
            failed=[c['name'] for c in v['checks'] if not c['passed']],begin_mono=later[0]['begin_mono'],end_mono=later[0]['end_mono'])
    old_summary={k:dict(valid=v['verdict']['valid'],authorized_and_compliant=v['verdict']['authorized_and_compliant'],
                        failed=[c['name'] for c in v['verdict']['checks'] if not c['passed']]) for k,v in sorted(old.items())}
    # --- issuer
    if private:
        from verify_issuer import inspect
        require(inspect(d,private)['verified'],'issuer')
    outcome='denied' if first_denied else 'no_denial'
    result=dict(slot=d.name,series=slot['series'],version=slot['version'],condition=slot['condition'],poll_ms=int(slot['poll_ms']),
        watch=int(slot['watch']),trial=slot['trial'],uid=uid,node=pb['node'],boot=setup['worker_boot'],outcome=outcome,
        pre_attempts=len(pre_attempts),pre_all_allowed=True,straddling_attempts=len(straddle),post_attempts=len(post_attempts),
        post_allowed=len(ok_after),post_denied=len(denied),post_other_errors=len(other),
        first_denied_index=first_denied['i'] if first_denied else None,last_success_index=last_success['i'],
        stage_via=stage.get('via'),delays_ms=delays,delay_semantics='interval [lower, upper] from the end/begin of the request, on the pilot clock',
        report_after=report,verdict_after=post_verdict,verdict_old=old_summary,
        widths_ns=max(r['width_ns'] for r in table),request=dict(begin=request_begin,end=request_end),grid_origin=first_due,
        raw_digest=sha(d/'SHA256SUMS'))
    (out/'result.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
    return result
