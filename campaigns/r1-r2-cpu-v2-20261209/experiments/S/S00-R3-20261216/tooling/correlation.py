"""Reconstruct the causal chain from distinct observations. No inferred timestamps."""
from controller import challenge
from policy_s import get,rows,require
from linkage import fields
from gates import exception_path
from sc09_source import KEY,validate_pair
from arm_scope import commit
from audit_setup import actor
import json
def certify(d,mode):
    m=get(d/'initial.json');uid=m['uid'];name=m['name'];retry=mode=='retry'
    obs=get(d/'observer.json')
    if obs['errors']==['ValueError: unconfirmed annotation'] and mode=='disappearance' and get(d/'request.json')['attempt']==1:
        # The first diagnostic is permanently ineligible. Only a fresh diagnostic uses the fixed reader.
        import diagnostic,observe_v2
        diagnostic.Capture=observe_v2.Capture
        return 'unqualified observer gap on unchanged Pod resourceVersion'
    require(obs['connected'] and not obs['errors'],'observer gap')
    parents=[fields(l)['id'] for l in get(d/'trace-end.json')['trace']
        if 'cgroup_mkdir:' in l and 'level=3 ' in l and uid.replace('-','_') in l]
    require(len(parents)==1,'parent count')
    parent=parents[0]
    logs=(d/'post-clean.log').read_text().splitlines()
    try:gen,later=exception_path(logs,uid,name,parent)
    except ValueError as exc:
        if str(exc)=='no parent annotation conflict':return str(exc)
        raise
    if later!=retry:return 'wrong retry path'
    plans=rows(d/'plan-stream.jsonl')
    times={p['line']:p['observer_ns'] for p in plans}
    require(len(times)==len(plans),'ambiguous plan rows')
    api=rows(d/'update-evidence.jsonl')
    require(len({e['audit_id'] for e in api})==len(api),'duplicate API event')
    errors=[i for i,l in enumerate(logs) if 'annotate target pod enforcement readiness' in l and 'object has been modified' in l and name in l]
    failures=[j for j,e in enumerate(api) if e['code']==409]
    require(len(errors)==len(failures),'unmatched 409')
    ok=[i for i,l in enumerate(logs) if 'startup plan' in l and uid in l and 'ok=true' in l]
    candidates=[(i,max(k for k in ok if k<i),j) for i,j in zip(errors,failures) if any(k<i for k in ok)]
    hits=[(i,k,j) for i,k,j in candidates if fields(logs[k])['leaf']==parent]
    if len(hits)!=1:return 'ambiguous parent conflicts'
    err,plan,j=hits[0];bad=api[j]
    require(bad['uid']==uid and bad['agent_uid']==get(d/'agent-before.json')['uid'],'writer UID')
    require(all(l in times for l in (logs[plan],logs[err])),'lost plan')
    events=[]
    def add(kind,at,**kw):
        events.append(dict(kw,kind=kind,observer_ns=at,seq=len(events),uid=uid))
    def planrow(kind,i):
        l=logs[i];v=fields(l)
        assert uid in l and 'ok=true' in l
        add(kind,times[l],line=i+1,leaf=v['leaf'],generation=v['generation'],ok=True,from_ns=v['from_ns'],to_ns=v['to_ns'],
            agent_uid=bad['agent_uid'],agent_principal=actor)
    def read(e):
        v,=[r for r in rows(d/'reads.jsonl') if r['audit_id']==e['audit_id']]
        a=v['pod']['metadata']
        require(a['uid']==uid and a['name']==name,'Pod reread')
        return v['pod'],dict(observer_ns=v['observer_ns'],uid=uid,rv=a['resourceVersion'],ready=a['annotations'].get(KEY))
    planrow('parent_write',plan)
    prior=[e for e in api[:j] if e['code']==200]
    previous=prior[-1]['ready'] if prior else None
    if prior and int(prior[-1]['rv'])>int(bad['request_rv']):return 'concurrent update'
    add('annotation_conflict',bad['observer_ns'],line=err+1,actor=actor,resource='pods',code=409,leaf=parent,generation=gen,
        audit_id=bad['audit_id'],prior_rv=bad['request_rv'],prior_ready=previous)
    po,sample=read(bad)
    if int(sample['rv'])<=int(bad['request_rv']):return 'ambiguous post-conflict read'
    commit(d/'conflict-pod.json',po)
    add('post_conflict_read',sample['observer_ns'],rv=sample['rv'],ready=sample['ready'])
    if retry:
        if j+1>=len(api) or api[j+1]['code']!=200:return 'retry response missing'
        update=api[j+1]
        if update.get('no_change'):return 'no annotation renewal'
        try:validate_pair(bad,update,sample)
        except ValueError as e:return 'unqualified '+str(e)
        if update['ready']==previous:return 'annotation unchanged'
        start=next(k for k in ok if k>err)
        if fields(logs[start])['generation']!=gen:return 'different generation'
        planrow('retry_plan',start)
        add('annotation_update',update['observer_ns'],**{k:update[k] for k in ('actor','code','resource','audit_id','rv','request_rv','ready')})
        pod,post=read(update)
        commit(d/'retry-pod.json',pod)
        add('pod_read',post['observer_ns'],rv=post['rv'],ready=post['ready'])
        q,=[v for v in rows(d/'policy-reads.jsonl') if v['audit_id']==update['audit_id']]
        pol=q['policy'];commit(d/'retry-P.json',pol)
        c,=[c for c in pol['status']['conditions'] if c['type']=='EnforcementReady']
        add('policy_read',q['observer_ns'],generation=pol['metadata']['generation'],applied=pol['status']['appliedPolicyGeneration'],
            observed=c['observedGeneration'],ready=c['status']=='True')
    elif len(api)>j+1:return 'later Pod update'
    add('retired',obs['ended_ns'],absent=get(d/'retired.json')['pod_tree_absent'],continuous_observation=obs['connected'])
    with (d/'trajectory.jsonl').open('x') as out:
        for e in events:print(json.dumps(e),file=out)
    if any(b['observer_ns']<=a['observer_ns'] for a,b in zip(events,events[1:])):return 'ambiguous observation order'
    require(challenge(d,retry)==uid,'final verification')
    return 'confirmed'
