"""Offline successor matcher. Read only archival inputs. Times are worker monotonic ns."""
import bisect,csv,json,re,sys
from collections import Counter,defaultdict
from pathlib import Path
C=next(p for p in Path(__file__).resolve().parents if p.name=='r1-r2-cpu-v2-20261209')
S=C/'experiments/S'
R=S/'S00-R2-20261216'
Q=S/'S00-R1-20261216-Q2'
N=C/'protocol'/R.name
sys.path.extend([str(R),str(N)])
from kernel import parse
from policy_s import require,get,rows

def assign(options):
    """Only forced edges. A cycle cannot be resolved by nearest time."""
    rem={k:set(v) for k,v in options.items()}
    result={}
    while rem:
        one={k:next(iter(v)) for k,v in rem.items() if len(v)==1}
        require(one and len(set(one.values()))==len(one),'no unique bijection')
        used=set(one.values())
        rem={k:v-used for k,v in rem.items() if k not in one}
        result.update(one)
    return result

def pair(calls,entries,proc):
    entries=sorted(entries,key=lambda r:r['ns'])
    times=[x['ns'] for x in entries]
    require(len(entries)==len(calls)==len({a['id'] for a in calls}),'syscall count')
    options={}
    bytid={}
    for c in calls:
        lo=c['begin_ns']-1000
        hi=c['return_ns']+1000
        ns=c['tid_ns']
        valid={j for j in range(bisect.bisect_left(times,lo),bisect.bisect_right(times,hi))
            if entries[j]['ns']<=entries[j]['exit']<=hi and entries[j]['errno']==c['connect_errno']}
        options[c['id']]=valid
        tids={entries[j]['tid'] for j in valid}
        if ns in proc:tids&={proc[ns]}
        bytid[ns]=bytid.get(ns,tids)&tids
    mapping=assign(bytid)
    selected=assign({c['id']:{i for i in options[c['id']] if entries[i]['tid']==mapping[c['tid_ns']]} for c in calls})
    require(set(selected.values())==set(range(len(entries))),'unmatched entry')
    return {k:entries[i] for k,i in selected.items()}

def phase(t,plan):
    if not plan:return 'unknown'
    lo,hi=plan['from_ns'],plan['to_ns']
    require(0<=hi-lo<=2_000_000,'activation width')
    return 'before' if t+1000<lo else ('after' if t-1000>hi else 'boundary')

def effect(received,errno,decision):
    if received:return 'received_despite_deny' if decision==1 else 'received'
    if errno==1 and decision==1:return 'proven_denial'
    return 'unresolved'

def fields(line):
    return {k:int(v) for k,v in re.findall(r'(\w+)=(\d+)',line)}

def witness(d):
    if (d/'witness.jsonl').exists():
        head,*w=rows(d/'witness.jsonl')
        return head['trial'],[(r['id'],r['port'],r['receive_ns']) for r in w]
    return get(d/'slot.json')['trial'],[(r['marker'],r['port'],r['mono']) for r in rows(d/'receiver.jsonl') if '/' in r['marker']]

def history(d,trace):
    uid=get(d/'initial.json')['uid']
    status=get(d/'status.json')
    probe,=[c for c in status['containerStatuses'] if c['name']=='probe']
    cid=probe['containerID'].split('//')[1]
    create,=[l for l in trace if 'cgroup_mkdir:' in l and cid in l and uid.replace('-','_') in l]
    leaf=fields(create)['id']
    exe,=[l for l in trace if 'sched_process_exec: filename=/probe ' in l]
    pid=fields(exe)['pid']
    proc={}
    if (d/'identity.json').exists():
        ident=get(d/'identity.json')
        first=ident['first']
        require((first['pid'],first['leaf'],first['container'])==(pid,leaf,cid),'process binding')
        for c in rows(d/'candidates.jsonl'):
            for side in ['before','after']:
                snap=c.get('snapshot',{}).get(side)
                if not snap or snap['container']!=cid:continue
                for host,ns in snap['ns'].items():
                    require(proc.setdefault(ns,int(host))==int(host),'TID reuse')
    logs=(d/'agent.log').read_text().splitlines()
    plans=[]
    hooks=defaultdict(list)
    for l in logs:
        if 'startup plan' in l and 'uid='+uid+' ' in l and f' leaf={leaf} ' in l and 'ok=true' in l:
            plans.append(dict(**fields(l),trusted='trusted=true' in l,enforcing='enforce=true' in l))
        if 'startup connect' not in l or f' leaf={leaf} ' not in l:continue
        h=fields(l)
        if h['pid']!=pid:continue
        require(h['decision'] in [0,1] and h['mode']==1,'unexpected hook fields')
        hooks[h['tid'],h['port']].append(h)
    plans.sort(key=lambda x:x['from_ns'])
    require(plans,'no application plan')
    trusted=next((x for x in plans if x['trusted'] and x['enforcing'] and x['skipped']==0),None)
    if (d/'identity.json').exists():
        require(trusted and trusted['generation']==ident['expected']['generation'],'generation mismatch')
    return pid,leaf,cid,proc,plans[0],trusted,hooks

def join(d,trial,w):
    calls=rows(d/'probe.jsonl')
    expected={f'{trial}/{i:04d}/{port}' for i in range(500) for port in (32181,32182)}
    require({x['id'] for x in calls}==expected and len(calls)==1000,'marker inventory')
    rx={k:(p,t) for k,p,t in w}
    require(len(rx)==len(w) and rx.keys()<=expected,'invalid witness IDs')
    data=get(d/'trace-end.json')
    start=get(d/'trace-begin.json')
    require(data['boot']==start['boot'] and '[mono]' in start['clock'],'boot or clock')
    for s in data['stats']:
        nums=re.findall(r'^(?:overrun|commit overrun|dropped events):\s*(\d+)',s,re.M)
        require(len(nums)==3 and not any(map(int,nums)),'trace loss')
    require(data['stats'],'missing trace stats')
    pid,leaf,cid,proc,first,trusted,hooks=history(d,data['trace'])
    pairs=pair(calls,parse(data['trace']),proc)
    neighbours=defaultdict(list)
    for a in calls:
        match=pairs[a['id']]
        match['port']=a['port']
        neighbours[match['tid']].append(match)
    first_due=min(a['due_ns'] for a in calls)
    for c in calls:
        k=c['id'];p=c['port']
        require(c['due_ns']==first_due+20_000_000*int(k.split('/')[1]) and int(k.split('/')[2])==p,'cadence or port')
        e=pairs[k]
        require(abs(e['ns']-c['begin_ns'])<=2_000_000,'local offset')
        available=hooks[e['tid'],p]
        hits=[h for h in available if e['ns']-1000<=h['ns']<=e['exit']+1000]
        require(len(hits)<=1,'ambiguous hook')
        h=hits[0] if hits else {}
        if h:
            require(not any(x['tid']==h['tid'] and x['ns']-1000<=h['ns']<=x['exit']+1000
                for x in neighbours.get(h['tid'],[]) if x is not e and x['port']==p),'hook fits multiple calls')
            available.remove(h)
        received=k in rx
        if received:require(rx[k][0]==p,'witness port')
        outcome=effect(received,e['errno'],h.get('decision'))
        yield dict(marker=k,pid=pid,host_tid=e['tid'],ns_tid=c['tid_ns'],container=cid,leaf=leaf,port=p,
            entry_ns=e['ns'],exit_ns=e['exit'],errno=e['errno'],hook_ns=h.get('ns'),decision=h.get('decision'),
            receipt_ns=rx[k][1] if received else None,first_plan=phase(e['ns'],first),trusted_enforcing=phase(e['ns'],trusted),
            first_generation=first['generation'],trusted_generation=trusted['generation'] if trusted else None,
            result=outcome)
    require(not any(hooks.values()),'orphan hook')
