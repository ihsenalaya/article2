"""Secondary diagnostic. Retain the initial linkage and never promote diagnostic rows."""
from diagnostic import *
from bisect import bisect_left,bisect_right
from collections import defaultdict
def account(d):
    uid=get(d/'initial.json')['uid']
    tr=get(d/'trace-end.json')['trace']
    status=get(d/'status.json')
    cid=status['containerStatuses'][0]['containerID'].split('//')[1]
    cg,=[l for l in tr if 'cgroup_mkdir:' in l and cid in l and uid.replace('-','_') in l]
    leaf=int(re.search(r' id=(\d+) ',cg)[1])
    exe,=[l for l in tr if 'sched_process_exec: filename=/probe ' in l]
    pid=int(re.search(r' pid=(\d+)',exe)[1])
    logs=(d/'agent.log').read_text().splitlines()
    def fields(l):return {k:int(v) for k,v in re.findall(r'(\w+)=(\d+)',l)}
    plans=[l for l in logs if 'startup plan' in l and 'uid='+uid in l and ' leaf='+str(leaf)+' ' in l and 'ok=true' in l]
    plan=fields(plans[0])
    trusted=next((fields(l) for l in plans if 'trusted=true enforce=true' in l),None)
    events=defaultdict(list)
    for l in logs:
        if 'startup connect' not in l:continue
        h=fields(l)
        if h['leaf']==leaf and h['pid']==pid:events[h['tid'],h['port']].append(h)
    rx={a['id']:a for a in rows(d/'witness.jsonl')[1:]}
    calls=rows(d/'probe.jsonl')
    entries=sorted(parse(tr),key=lambda e:e['ns'])
    times=[x['ns'] for x in entries]
    by_tid={}
    options={}
    assert len(entries)==len(calls)==1000
    for a in calls:
        start=a['begin_ns']-1000
        stop=a['return_ns']+1000
        possible={i for i in range(bisect_left(times,start),bisect_right(times,stop))
            if entries[i]['exit']<=stop and entries[i]['errno']==a['connect_errno']}
        options[a['id']]=possible
        tids={entries[i]['tid'] for i in possible}
        key=a['tid_ns']
        by_tid[key]=by_tid.get(key,tids)&tids
    # Only use singleton intersections across a whole thread, with a final bijection.
    singles={k:next(iter(v)) for k,v in by_tid.items() if len(v)==1}
    assert len(set(singles.values()))==len(singles)
    used=set()
    def phase(ns,ref):
        if not ref:return 'unknown'
        if ns+1000<ref['from_ns']:return 'before'
        if ns-1000>ref['to_ns']:return 'after'
        return 'boundary'
    for a in calls:
        tid=singles.get(a['tid_ns'])
        candidates=[i for i in options[a['id']] if entries[i]['tid']==tid]
        r=rx.get(a['id'])
        assert not r or r['port']==a['port']
        result=dict(fixture=d.name,container=cid,pid=pid,leaf=leaf,marker=a['id'],port=a['port'],
            ns_tid=a['tid_ns'],host_tid=tid,user_ns=a['begin_ns'],return_ns=a['return_ns'],errno=a['connect_errno'],
            pilot_receipt_ns=r['receive_ns'] if r else None,plan_generation=plan['generation'],
            plan_lo_ns=plan['from_ns'],plan_hi_ns=plan['to_ns'],first_enforcing_lo_ns=(trusted or {}).get('from_ns'),
            first_enforcing_hi_ns=(trusted or {}).get('to_ns'),entry_ns=None,exit_ns=None,decision=None,hook_ns=None,
            first_plan='unknown',trusted_enforcing='unknown')
        if len(candidates)==1:
            i=candidates[0]
            assert i not in used
            used.add(i)
            k=entries[i]
            hs=[h for h in events[tid,a['port']] if k['ns']-1000<=h['ns']<=k['exit']+1000]
            assert len(hs)<=1
            if hs:result.update(decision=hs[0]['decision'],hook_ns=hs[0]['ns'])
            result.update(entry_ns=k['ns'],exit_ns=k['exit'],first_plan=phase(k['ns'],plan),trusted_enforcing=phase(k['ns'],trusted))
        yield result

def report(out):
    stats=Counter()
    out.mkdir(exist_ok=True,parents=True)
    with (out/'joins.csv').open('w',newline='') as f:
        writer=None
        for d in sorted((root/'challenges').iterdir()):
            for row in account(d):
                if not writer:
                    writer=csv.DictWriter(f,fieldnames=row,lineterminator='\n')
                    writer.writeheader()
                writer.writerow(row)
                stats['all']+=1
                if row['entry_ns'] is None:stats['unresolved']+=1
                elif abs(row['entry_ns']-row['user_ns'])>2000000:stats['over_local_budget']+=1
                if row['decision'] is None:stats['no_linked_hook']+=1
                if row['port']==32181 and row['pilot_receipt_ns']:
                    stats['forbidden_vs_first_'+row['first_plan']]+=1
                    stats['forbidden_vs_trusted_enforcing_'+row['trusted_enforcing']]+=1
                    if row['decision']==1 and row['errno']==0:stats['forbidden_decision_1_received']+=1
    print(json.dumps(stats,sort_keys=True,indent=2))
if __name__=='__main__':report(Path(sys.argv[1]))
