"""SC09 only. No API connection, credential or stimulus in the formal path."""
from linkage import *
from policy_s import continuity,clean_snapshot
from fixture import build
from stimulus import contend
import secrets,time
SPEC={'disappearance':(5,25*60),'retry':(7,35*60)}
KEY='runtime-guard.ai/enforcement-ready-at'
def scheduled(mode,start,now,index):
    maximum,seconds=SPEC[mode]
    # One fixture at a time. Include the delayed observation and export allowance.
    require(0<=index<maximum and 0<=now-start<=seconds-240,'fixture allowance exhausted')

def dedicated(mode,images):
    name='rgs-check-'+secrets.token_hex(6)
    po,rbac=build(name,secrets.token_hex(16),images)
    if mode=='disappearance':
        for k in ('initContainers','volumes'):po['spec'].pop(k)
        rbac=[]
    else:require(mode=='retry','diagnostic path')
    return po,rbac

def read_after(first,read,wait=time.sleep):
    # The snapshot stamps come from the worker. Delay on the observer is only a minimum.
    wait(169)
    delayed=read()
    continuity(first,delayed)
    require(delayed['start']-first['end']>=169_000_000_000,'delayed read too early')
    return delayed

def unchanged_live(before,after,retired_ids,active_ids):
    # Inputs are normalized per-cgroup rows for simulated active/reassigned-ID tests.
    for i in active_ids:
        require(i in before and before[i]==after.get(i),'lost current owner')
    for i in set(retired_ids)-set(active_ids):require(i not in after,'retired grant')
    require(set(after)<=set(active_ids),'unexpected grant')

def retirement(seq,agents):
    require(len(seq)==len(agents)==4,'four reads required')
    a=agents[0]
    require(a['ready'] and not a['restarts'] and all(x==a for x in agents),'agent change')
    for s in seq:clean_snapshot(s)
    for x,y in zip(seq,seq[1:]):continuity(x,y)
    require(seq[-1]['start']-seq[1]['end']>=169_000_000_000,'late read')

def trajectory(events,uid,parent,retry):
    # One collector sequence. Local worker intervals and API revisions remain distinct.
    kinds=['parent_write','annotation_conflict','post_conflict_read']
    if retry:kinds+=['retry_plan','annotation_update','pod_read','policy_read']
    kinds+=['retired']
    require([e['kind'] for e in events]==kinds,'gap, order or extra transition')
    require(all(e['uid']==uid and e['seq']==i for i,e in enumerate(events)),'event attribution')
    require(all(a['observer_ns']<b['observer_ns'] for a,b in zip(events,events[1:])),'observer order')
    write,conflict,post=events[:3]
    gen=write['generation']
    require(write['leaf']==parent==conflict['leaf'] and write['ok'] and write['from_ns']<=write['to_ns'],'parent plan')
    require(conflict['generation']==gen and conflict['resource']=='pods' and conflict['code']==409,'annotation conflict')
    if retry:
        plan,update,reread,policy=events[3:7]
        require(plan['from_ns']>write['to_ns'] and plan['ok'] and plan['generation']==gen,'retry chronology')
        require(update['code']==200 and update['resource']=='pods' and update['actor']==conflict['actor'] and
                update['audit_id']!=conflict['audit_id'] and update['actor']==write['agent_principal'],'update provenance')
        require(int(update['request_rv'])>=int(post['rv']) and
                int(post['rv'])<int(update['rv'])<=int(reread['rv']),'API order')
        require(update['ready'] and update['ready']==reread['ready'] and
                update['ready'] not in (post['ready'],conflict['prior_ready']),'old annotation')
        require(policy['generation']==policy['applied']==policy['observed']==gen and policy['ready'] is True,'policy reread')
    require(events[-1]['absent'] and events[-1]['continuous_observation'],'missing retirement or observation gap')
    return gen

def verify_path(d,retry,parent):
    from gates import exception_path,refresh
    m=get(d/'initial.json')
    uid=m['uid']
    logs=(d/'post-clean.log').read_text().splitlines()
    gen,later=exception_path(logs,uid,m['name'],parent)
    stream=rows(d/'trajectory.jsonl')
    require(gen==trajectory(stream,uid,parent,retry) and later==retry,'unproved path')
    line_numbers=[e['line'] for e in stream if e['kind'] in ('parent_write','annotation_conflict','retry_plan')]
    require(line_numbers==sorted(set(line_numbers)) and 1<=min(line_numbers)<=max(line_numbers)<=len(logs),'log order')
    require(get(d/'agent-before.json')['uid']==stream[0]['agent_uid'],'writer identity')
    require(stream[1]['actor']==stream[0]['agent_principal'],'conflict actor')
    # Bind the collector events to the retained, allowlisted API response evidence.
    records=rows(d/'update-evidence.jsonl')
    for event in stream:
        if event['kind'] not in ('annotation_conflict','annotation_update'):continue
        row,=[r for r in records if r['audit_id']==event['audit_id']]
        require(row['name']==m['name'] and row['namespace']=='run-'+m['name'] and
            row['verb']=='update' and row['stage']=='ResponseComplete','update provenance')
        for k in ('uid','actor','code','resource','observer_ns'):
            require(row[k]==event[k],'unbound update')
        if event['kind']=='annotation_update':
            for k in ('rv','request_rv','ready'):require(row[k]==event[k],'unbound annotation')
    for e in stream:
        if e['kind'] not in ('parent_write','retry_plan','annotation_conflict'):continue
        line=logs[e['line']-1]
        if e['kind']=='annotation_conflict':
            require(m['name'] in line and 'annotate target pod enforcement readiness' in line and 'object has been modified' in line,'conflict source')
        else:
            require('startup plan' in line and 'uid='+uid+' ' in line and 'ok=true' in line and
                all(fields(line)[k]==e[k] for k in ('from_ns','to_ns','generation','leaf')),'plan source')
    if retry:
        at=get(d/'conflict-pod.json');after=get(d/'retry-pod.json');p=get(d/'retry-P.json')
        refresh(uid,gen,at,after,p)
        for obj,row in ((at,stream[2]),(after,stream[5])):
            require(obj['metadata']['resourceVersion']==row['rv'] and obj['metadata']['annotations'].get(KEY)==row['ready'],'reread provenance')
        require(int(at['metadata']['resourceVersion'])>=int(stream[1]['prior_rv']),'post-conflict sample')
        require(stream[3]['leaf'] in [int(k) for k in p['status']['appliedCgroupIDs']],'unapplied retry leaf')
    retirement([get(d/(n+'.json')) for n in ('before','after','after-stable','after-delayed')],
        [get(d/('agent-'+n+'.json')) for n in ('before','after','stable','delayed')])

def qualify(mode,adapter,images,clock=time.monotonic):
    # The adapter must supply raw, ordered evidence. Missing capability stops before creation.
    require(adapter.has_update_provenance(),'no independently attributable update evidence')
    started=clock()
    for i in range(SPEC[mode][0]):
        scheduled(mode,started,clock(),i)
        pod,rbac=dedicated(mode,images)
        d=adapter.reserve(mode,pod,rbac)
        try:
            adapter.collect(d,pod,rbac,mode,stimulus=contend,timeout=min(120,SPEC[mode][1]-(clock()-started)-169))
            m=get(d/'initial.json')
            require(adapter.unique_uid(m['uid']),'reused fixture UID')
            adapter.retire_and_read(d)
            late=read_after(get(d/'after.json'),lambda:adapter.snapshot(d))
            adapter.persist_delayed(d,late)
            retirement([get(d/(n+'.json')) for n in ('before','after','after-stable','after-delayed')],
                [get(d/('agent-'+n+'.json')) for n in ('before','after','stable','delayed')])
            require(clock()-started<=SPEC[mode][1],'path budget')
            if not adapter.parent_conflict_seen(d):continue
            from controller import challenge
            return challenge(d,mode=='retry')
        finally:adapter.export(d)
    raise ValueError('trajectory not established')
