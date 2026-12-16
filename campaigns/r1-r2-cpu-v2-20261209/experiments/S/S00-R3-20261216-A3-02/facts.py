"""Preserve non-secret observations before any scientific admissibility assertion."""
import json,os,hashlib
from pathlib import Path
from linkage import witness,join,get,rows,fields
from kernel import stamp
def durable(p,data):
    encoded=(json.dumps(data,sort_keys=True,indent=2)+'\n').encode()
    if p.exists():
        if p.read_bytes()!=encoded:raise ValueError('conflicting evidence '+p.name)
        return
    with p.open('xb') as f:
        f.write(encoded);f.flush();os.fsync(f.fileno())
def preserve(d,out):
    out.mkdir(exist_ok=True,parents=True)
    obj=dict(slot=d.name,valid=None,authorized_and_compliant=None,worker_exec_ns=None,
        plan_events=[],markers=None,raw_forbidden_receipts=None,issues=[],cleanup=None)
    def capture(key,fn):
        try:return fn()
        except Exception as exc:obj['issues'].append([key,type(exc).__name__])
    def collect():
        trial,w=witness(d)
        obj.update(trial=trial,markers=w,raw_forbidden_receipts=sum(p==32181 for _,p,_ in w))
        return trial,w
    received=capture('witness',collect)
    def verdict():
        verdicts=rows(d/'verdicts.jsonl')
        v=verdicts[-1]['verdict']
        obj.update(valid=v['valid'],authorized_and_compliant=v['authorized_and_compliant'])
    capture('verdict',verdict)
    def trace():
        t=get(d/'trace-end.json')['trace']
        obj['worker_exec_ns']=[stamp(l) for l in t if 'sched_process_exec: filename=/probe ' in l]
        uid=get(d/'initial.json')['uid']
        obj['uid']=uid
        obj['plan_events']=[dict(**fields(l),trusted='trusted=true' in l,enforcing='enforce=true' in l,ok='ok=true' in l)
            for l in (d/'agent.log').read_text().splitlines() if 'startup plan' in l and 'uid='+uid+' ' in l]
    capture('trace',trace)
    def cleanup():
        counts={}
        for name in ['after','after-stable']:
            if (d/(name+'.json')).exists():
                s=get(d/(name+'.json'))['data']
                counts[name]=sum(len(s[k]) for k in ('exec_rules','file_rules','net_rules'))
        obj['cleanup']=dict(rule_counts=counts,retirement_observed=(d/'retired.json').exists())
    capture('cleanup',cleanup)
    durable(out/'observed.json',obj)
    linked=[]
    errors=[]
    if received:
        try:
            for c in join(d,*received):linked.append(c)
        except Exception as exc:errors.append(type(exc).__name__+': '+str(exc)[:120])
    durable(out/'linkage.json',dict(complete_join=not errors and len(linked)==1000,errors=errors,calls=linked))
    return obj,linked,errors
