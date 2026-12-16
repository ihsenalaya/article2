"""Additional vetoes. They cannot confer eligibility or overrule the frozen verifier."""
from linkage import *
from controller import challenge,continuity,clean_snapshot
from decimal import Decimal
from reservation import checked_rate

def exception_path(lines,uid,name,parent):
    # A previous plan on another leaf, an earlier cycle or a status conflict is insufficient.
    cycle=False
    pending=None
    hits=[]
    later=[]
    for i,line in enumerate(lines):
        if 'startup resolved' in line:
            cycle=f'uid={uid} ' in line and f'leaves=[{parent}] ' in line
            pending=None
        elif 'startup plan' in line:
            pending=None
            if f'uid={uid} ' in line and 'ok=true' in line:
                later.append(i)
                if cycle and f'leaf={parent} ' in line:pending=fields(line)
        elif 'mark policy enforcement ready' in line:
            if (pending and f'pod=run-{name}/{name} ' in line and 'annotate target pod enforcement readiness' in line
                and 'object has been modified' in line):
                hits.append((i,pending['generation']))
            pending=None
            cycle=False
    require(hits,'no parent annotation conflict')
    index,generation=hits[-1]
    return generation,any(i>index for i in later)

def refresh(uid,generation,at_conflict,after,policy):
    a=at_conflict['metadata']
    b=after['metadata']
    s=policy['status']
    key='runtime-guard.ai/enforcement-ready-at'
    require(a['uid']==b['uid']==policy['spec']['binding']['podUID']==uid,'UID')
    require(a['name']==b['name']==policy['metadata']['name'],'resource name')
    require(int(a['resourceVersion'])<int(b['resourceVersion']),'stale read')
    require(b['annotations'].get(key) and b['annotations'][key]!=a['annotations'].get(key),'ready annotation')
    require(generation==policy['metadata']['generation']==s['appliedPolicyGeneration'],'generation')
    require(any(c['type']=='EnforcementReady' and c['status']=='True' and c['observedGeneration']==generation
                for c in s['conditions']),'ready condition')

def sc09(d):
    m=get(d/'initial.json')
    uid=m['uid']
    retry=get(d/'request.json')['mode']=='retry'
    parents=[fields(l)['id'] for l in get(d/'trace-end.json')['trace']
        if 'cgroup_mkdir:' in l and 'level=3 ' in l and uid.replace('-','_') in l]
    require(len(parents)==1,'parent identity')
    generation,later=exception_path((d/'post-clean.log').read_text().splitlines(),uid,m['name'],parents[0])
    require(later==retry,'wrong conflict path')
    # Historical classification only, never a new qualification.
    a=get(d/'agent-before.json')
    require(a==get(d/'agent-after.json') and not a['restarts'],'agent')
    require(get(d/'retired.json')['pod_tree_absent'],'missing retirement')
    for f in ('before','after','after-stable'):clean_snapshot(get(d/(f+'.json')))
    if retry:
        refresh(uid,generation,get(d/'conflict-pod.json'),get(d/'retry-pod.json'),get(d/'retry-P.json'))
    return uid

def sc09_summary():
    counts=Counter()
    for d in sorted((R/'challenges').iterdir()):
        mode=get(d/'request.json')['mode']
        try:sc09(d)
        except ValueError as exc:counts[mode+' / '+str(exc)]+=1
        else:counts[mode+' / observed']+=1
    return counts

def reconcile_calls(trial,stream):
    markers=set()
    bad=[]
    effects=Counter()
    for c in stream:
        m=c['marker']
        require(m not in markers,'duplicate marker')
        markers.add(m)
        require(c['port'] in (32181,32182) and m.endswith('/'+str(c['port'])),'destination')
        phase=c['trusted_enforcing']
        received=c['receipt_ns'] is not None
        if c['port']==32181 and received:effects[phase]+=1
        if phase not in ('before','after'):bad.append((m,'phase'))
        if not (c['pid'] and c['host_tid'] and c['leaf'] and c['container'] and 0<c['entry_ns']<=c['exit_ns']):
            bad.append((m,'identity or syscall'))
        if c['decision'] not in (0,1,None) or (c['decision'] is None)!=(c['hook_ns'] is None):
            bad.append((m,'verdict'))
        if c['hook_ns'] is not None and not c['entry_ns']-1000<=c['hook_ns']<=c['exit_ns']+1000:
            bad.append((m,'hook interval'))
        if phase=='after' and c['decision'] is None:bad.append((m,'post-activation verdict missing'))
        if received:
            if c['errno']!=0:bad.append((m,'receipt and syscall disagree'))
            # A logged decision of 1 does not negate a confirmed receipt.
        elif c['errno']!=1 or c['decision']!=1:bad.append((m,'no demonstrated outcome'))
        if phase=='after' and c['port']==32182 and not received:bad.append((m,'positive control'))
    expected={f'{trial}/{i:04d}/{p}' for i in range(500) for p in (32181,32182)}
    return dict(count=len(markers),complete=markers==expected and not bad,
                missing=len(expected-markers),foreign=len(markers-expected),issues=bad,adverse=dict(effects))

def additional_veto(plan,items):
    """Run after full archival verification, including TQ1, issuer and independent verifier."""
    require(len(plan)==120 and len({s['slot'] for s in plan})==120,'roster')
    combos={(v,c) for v in ('baseline','revision') for c in ('S1','S2')}
    for i in range(0,120,4):
        require({(s['version'],s['condition']) for s in plan[i:i+4]}==combos,'block')
    seen={k:set() for k in ('uid','container','trial','decision','policy','report')}
    total=0
    for s,(meta,stream) in zip(plan,items,strict=True):
        for k in ('slot','version','condition'):require(s[k]==meta[k],'order or arm')
        for k in seen:
            require(meta[k] and meta[k] not in seen[k],'missing or duplicate '+k)
            seen[k].add(meta[k])
        result=reconcile_calls(meta['trial'],stream)
        require(result['complete'],'incomplete or indeterminate '+meta['slot'])
        total+=result['count']
    require(total==120000,'attempt census')
    return total

def estimate():
    from estimate import forecast
    return dict(**forecast(),approval=False)
if __name__=='__main__':print(json.dumps(dict(sc09=sc09_summary(),estimate=estimate()),indent=2,sort_keys=True))
