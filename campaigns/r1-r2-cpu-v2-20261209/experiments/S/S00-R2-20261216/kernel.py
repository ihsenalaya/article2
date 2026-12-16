"""Independent tracefs join by task, time bracket, syscall result and LSM evidence."""
import re
from collections import defaultdict, Counter
from binding import need,recipient,unique_pairs
def stamp(line):
    return int(re.search(r' (\d+[.]\d{6}): ',line)[1].replace('.',''))*1000
def parse(trace):
    calls=[];opened={}
    for l in trace:
        if 'sys_connect' not in l or 'probe-' not in l:continue
        tid=int(re.search(r'probe-(\d+)',l)[1])
        if 'sys_connect(' in l:
            need(tid not in opened,'unpaired kernel entry')
            opened[tid]=stamp(l)
        elif 'sys_connect ->' in l:
            ret=int(l.split('->')[-1].strip(),0)
            if ret>=2**63:ret-=2**64
            calls.append(dict(tid=tid,ns=opened.pop(tid),exit=stamp(l),errno=-ret))
    need(not opened,'missing syscall exit')
    return calls
def match(trace,rows,rx,logs,identity,candidates,activation):
    entries=parse(trace)
    tids={}
    for c in candidates:
        for side in ['before','after']:
            field=c.get('snapshot',{}).get(side)
            if not field or field['container']!=identity['first']['container']:continue
            for host,ns in field['ns'].items():
                need(tids.setdefault(ns,int(host))==int(host),'TID reuse')
    leaf=identity['first']['leaf'];pid=identity['first']['pid']
    hooks={}
    for l in logs:
        if 'startup connect' not in l:continue
        h={k:int(v) for k,v in re.findall(r'(\w+)=(\d+)',l)}
        if h['leaf']!=leaf or h['pid']!=pid:continue
        key=(h['ns'],h['tid'],h['port'])
        need(h['mode']==1 and key not in hooks,'hook identity')
        hooks[key]=h
    # Some Go threads are created after the last /proc sample. Recover only
    # a unique TID from the exact process, port, leaf and syscall bracket.
    observed=set(tids)
    for r in rows:
        possible={h['tid'] for n,h in hooks.items() if h['port']==r['port'] and r['begin_ns']<=h['ns']<=r['return_ns']}
        if len(possible)==1:
            t=next(iter(possible))
            need(tids.setdefault(r['tid_ns'],t)==t,'conflicting TID')
    need(len(tids)==len(set(tids.values())),'non-unique namespace TID')
    calls=[dict(id=r['id'],start=r['begin_ns'],end=r['return_ns'],tid=tids[r['tid_ns']],port=r['port']) for r in rows]
    pairs=unique_pairs(calls,entries)
    output=[]
    for a in sorted(rows,key=lambda a:a['begin_ns']):
        k=entries[pairs[a['id']]]
        ns=k['ns']
        need(k['errno']==a['connect_errno'] and ns<=k['exit']<=a['return_ns']+1000,'bad syscall return')
        events=[n for n,h in hooks.items() if h['tid']==k['tid'] and h['port']==a['port'] and ns-1000<=h['ns']<=k['exit']+1000]
        need(len(events)<=1,'ambiguous verdict')
        h=hooks.pop(events[0]) if events else None
        verdict=('deny' if h['decision']==1 else 'allow') if h else 'missing'
        marker=rx.get(a['id'])
        effect=recipient(ns-1000,ns+1000,activation,bool(marker),k['errno'],verdict)
        if marker:need(marker['port']==a['port'],'wrong witness port')
        output.append(dict(marker=a['id'],host_pid=pid,host_tid=k['tid'],namespace_tid=a['tid_ns'],
            tid_source='proc' if a['tid_ns'] in observed else 'unique_lsm',leaf=leaf,port=a['port'],
            due_ns=a['due_ns'],user_ns=a['begin_ns'],kernel_ns=ns,hook_ns=h['ns'] if h else None,
            verdict=verdict,kernel_exit_ns=k['exit'],errno=k['errno'],user_return_ns=a['return_ns'],
            pilot_receipt_ns=marker['mono'] if marker else None,phase='pre' if ns+1000<activation[0] else ('post' if ns-1000>activation[1] else 'boundary'),
            result=effect if a['port']==32181 else ('received' if marker else 'unconfirmed')))
    need(not hooks,'unmatched kernel verdict')
    return output
