"""Reconcile histories independently. Worker chronology is never subtracted from pilot time."""
from linkage import *
from kernel import stamp
from statistics import median
import hashlib

def table(dest,name,items):
    with (dest/name).open('x',newline='') as f:
        writer=csv.DictWriter(f,fieldnames=items[0],lineterminator='\n')
        writer.writeheader()
        writer.writerows(items)

def topology(d):
    uid=get(d/'initial.json')['uid']
    status=get(d/'status.json')
    events=[l for l in get(d/'trace-end.json')['trace'] if 'cgroup_mkdir:' in l and uid.replace('-','_') in l]
    parent,=[l for l in events if ' level=3 ' in l]
    containers=[l for l in events if ' level=4 ' in l and 'cri-containerd-' in l]
    ids={'parent':fields(parent)['id']}
    for c in status.get('initContainerStatuses',[])+status['containerStatuses']:
        cid=c['containerID'].split('//')[1]
        l,=[s for s in containers if cid in s]
        require(c['name'] not in ids,'duplicate role')
        ids[c['name']]=fields(l)['id']
        containers.remove(l)
    sandbox,=containers
    ids['sandbox']=fields(sandbox)['id']
    require(len(set(ids.values()))==len(ids) and 'probe' in ids,'topology')
    return ids,stamp(parent),stamp(sandbox)

def sc09(dest):
    actions=[];fixtures=[];totals=Counter();late=[];s2=[]
    with (R/'audit/results/fixtures.csv').open() as f:
        for record in csv.DictReader(f):
            d=R/'challenges'/record['folder']
            uid=get(d/'initial.json')['uid']
            ids,start,sb=topology(d)
            require(record['uid']==uid and all(int(record[k])==v for k,v in ids.items()),'fixture mismatch')
            role={v:k for k,v in ids.items()}
            plans=[];current=None;parent=None
            retry=record['mode']=='retry'
            conflicts=Counter()
            for n,l in enumerate((d/'post-clean.log').read_text().splitlines(),1):
                if 'startup resolved' in l:current=None
                if 'startup plan' in l and f'uid={uid} ' in l and 'ok=true' in l:
                    current=fields(l)
                    plans.append(current)
                    if current['leaf']==ids['parent'] and parent is None:parent=current
                if not ('object has been modified' in l and record['name'] in l):continue
                kind='annotation' if 'annotate target pod enforcement readiness' in l else ('policy_status' if 'update RuntimeSecurityPolicy enforcement status' in l else 'other')
                require(current and current['leaf'] in role,'ambiguous conflict')
                target=role[current['leaf']]
                conflicts[kind]+=1
                totals[record['mode']+'_'+kind+'_'+target]+=1
                actions.append(dict(name=record['name'],uid=uid,mode=record['mode'],line=n,kind=kind,target=target,
                    leaf=current['leaf'],generation=current['generation'],plan_from_ns=current['from_ns'],plan_to_ns=current['to_ns'],
                    utc_log=l.split(' ')[0].removeprefix('time=')))
            require(conflicts['annotation']==int(record['pod_annotation_conflicts']) and conflicts['policy_status']==int(record['policy_status_conflicts']),'events')
            duration=parent['from_ns']-start if parent else None
            if retry:
                if not parent:totals['parent_absent']+=1
                elif duration>10**10:
                    late.append(duration)
                    totals['parent_late']+=1
                else:
                    require(conflicts['policy_status']>0,'early parent without status conflict')
                    totals['parent_early']+=1
            fixtures.append(dict(name=record['name'],uid=uid,mode=record['mode'],**ids,parent_created_ns=start,
                parent_first_plan_ns=parent['from_ns'] if parent else None,parent_generation=parent['generation'] if parent else None,
                worker_delay_ns=duration,first_child_delay_ns=sb-start,annotation=conflicts['annotation'],policy_status=conflicts['policy_status']))
    for d in sorted((Q/'records').iterdir()):
        ids,start,sb=topology(d)
        condition=get(d/'slot.json')['condition']
        require(('launcher' in ids)==(condition=='S2'),'missing launcher')
        s2.append(dict(slot=d.name,condition=condition,uid=get(d/'initial.json')['uid'],parent=ids['parent'],
            sandbox=ids['sandbox'],launcher=ids.get('launcher'),probe=ids['probe'],worker_delay_ns=sb-start))
    table(dest,'topology.csv',s2)
    table(dest,'conflicts.csv',actions)
    table(dest,'parent.csv',fixtures)
    return dict(counts=totals,late_range_ns=[min(late),max(late)],median_first_child_ns={
        s:median(x['worker_delay_ns'] for x in s2 if x['condition']==s) for s in ['S1','S2']})

def connections(dest):
    with (R/'audit/results/joins.csv').open() as f:previous={r['marker']:r for r in csv.DictReader(f)}
    adverse=[];counts=Counter();by=Counter();failures=[];divergences=[]
    for d in sorted((R/'challenges').iterdir()):
        uid=get(d/'initial.json')['uid']
        lines=(d/'post-clean.log').read_text().splitlines()
        for i,l in enumerate(lines,1):
            if 'hash(P_received)' in l:
                failures.append(dict(name=d.name,uid=uid,line=i,message=l))
        trial,w=witness(d)
        calls=list(join(d,trial,w))
        hooks=defaultdict(list)
        for l in (d/'agent.log').read_text().splitlines():
            if 'startup connect' in l:
                h=fields(l)
                if h['leaf']==calls[0]['leaf'] and h['pid']==calls[0]['pid']:hooks[h['port']].append(h)
        seen={}
        for c in rows(d/'probe.jsonl'):
            cand=[h for h in hooks[c['port']] if c['begin_ns']<=h['ns']<=c['return_ns']]
            possible={h['tid'] for h in cand}
            ns=c['tid_ns']
            if len(possible)==1:
                tid=next(iter(possible))
                if ns in seen and seen[ns]!=tid:
                    divergences.append(dict(fixture=d.name,marker=c['id'],ns_tid=ns,initial_host=seen[ns],overlapping_host=tid,
                       detail='same namespace thread, different time-only hook attribution'))
                seen.setdefault(ns,tid)
        for r in calls:
            old=previous[r['marker']]
            if r['ns_tid'] not in seen:
                divergences.append(dict(fixture=d.name,marker=r['marker'],ns_tid=r['ns_tid'],initial_host=None,overlapping_host=None,
                    detail='no singleton hook for this namespace thread'))
            if r['port']==32182:
                require(r['receipt_ns'] and r['errno']==0,'control')
                counts['control_received']+=1
                continue
            if r['result']=='proven_denial':
                require(r['trusted_enforcing']=='after' and r['hook_ns'] is not None,'denial')
                counts['denied_after_trusted']+=1
            elif r['first_plan']=='before':
                require(r['receipt_ns'] and not r['errno'],'pre receipt')
                counts['received_before_first']+=1
            else:
                require(r['result']=='received_despite_deny' and r['errno']==0 and r['trusted_enforcing']=='before','adverse')
                p=[l for l in lines if 'startup plan' in l and f'uid={uid} ' in l and f"leaf={r['leaf']} " in l and 'ok=true' in l]
                require('trusted=false enforce=false' in p[0] and 'trusted=true enforce=true' in p[1],'plan flags')
                one,two=map(fields,p[:2])
                require(one['generation']==1 and two['generation']==2,'generations')
                require(one['to_ns']<r['entry_ns']-1000 and r['exit_ns']+1000<two['from_ns'],'window')
                require(int(old['plan_hi_ns'])==one['to_ns'] and int(old['first_enforcing_lo_ns'])==two['from_ns'],'plan range')
                require(old['decision']=='1' and old['errno']=='0' and int(old['pilot_receipt_ns'])==r['receipt_ns'],'receipt')
                h,=[v for v in hooks[32181] if v['ns']==r['hook_ns'] and v['tid']==r['host_tid']]
                require(h['mode']==h['decision']==1,'decision mode')
                adverse.append(dict(fixture=d.name,uid=uid,plan_1_end_ns=one['to_ns'],plan_2_start_ns=two['from_ns'],
                    mode=h['mode'],user_begin_ns=old['user_ns'],user_return_ns=old['return_ns'],**r))
                by[(d.name,r['leaf'])]+=1
                counts['received_between_plans']+=1
    require(counts==dict(control_received=19000,denied_after_trusted=18149,received_before_first=702,received_between_plans=149),'historical census')
    require(sorted(by.values())==[49,50,50] and len(failures)==5,'diagnostics')
    table(dest,'adverse149.csv',adverse)
    table(dest,'mismatches.csv',failures)
    table(dest,'initial_errors.csv',divergences)
    return dict(counts=counts,adverse_by_fixture={k[0]+' / '+str(k[1]):v for k,v in by.items()},first_pass_errors=Counter(x['fixture'] for x in divergences))
if __name__=='__main__':
    dest=Path(sys.argv[1])
    dest.mkdir(exist_ok=False)
    print(json.dumps(dict(sc09=sc09(dest),links=connections(dest)),indent=2,sort_keys=True))
