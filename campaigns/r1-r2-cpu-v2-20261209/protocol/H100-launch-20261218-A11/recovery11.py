"""Allow one new pair after a documented transport or collector fault. Never retry a scientific result."""
import json,re,time
from pathlib import Path

def eligible(err):
    if any(x in err.lower() for x in ('cuda error','illegal memory','device-side assert','nonconforming','noncompliance',
        'denial','authorization','incorrect numerical','invalid signature','unknown','unconfirmed','invalid t','hook drift')):
        return False
    return any(s in err for s in ('TimeoutExpired:', 'ConnectionResetError:', 'BrokenPipeError:',
        'ConnectionAbortedError:', 'URLError:', 'RemoteDisconnected:', 'missing or multiple retirement receipts',
        'TimeoutError: no post-result T','TimeoutError: no device witness','TimeoutError: The read operation timed out'))

def recover(d,adapter,stage,record,step):
    c=adapter.api
    a=adapter.admission
    err=(d/('step-'+stage+'.err')).read_text(errors='replace')
    now=time.time()
    if not eligible(err) or c.valid()<1560 or a.local(d/'switch-deadline')-now<1060:return False
    adapter.guard('vllm')
    before=a.local(d/'archive-opened-identity')
    if a.collector.baseline(c.sh)!=before or any(a.collector.read_tables(c.sh,before).values()):return False
    if a.local(d/'device-qualified')['pass'] is not True:return False
    old=[]
    for p in list(d.glob('transformers-*'))+list(d.glob('vllm-*')):
        if not (p/'removed-01.json').exists() or not (p/'archive').exists():return False
        for f in p.glob('archive/*/*.published.json'):
            s=a.local(f)['status']
            if s['conformance']!='conform' or s.get('lossUnknown') or s.get('eventsDroppedSinceLastEvidence'):return False
        old.append(p.name)
    if not old:return False
    if a.kub('-n rg-h0 get pods,runtimesecuritypolicies,aiplacementdecisions -o name').strip():return False
    c.sh('test ! -e /run/rg-h0/launch; test ! -e /run/rg-h0-agent/permit.json;test -z "$(nvidia-smi --query-compute-apps=pid --format=csv,noheader)"')
    record(d,'one-recovery.json',dict(failure=stage,original=old,when=time.time()))
    for name in ('transformers','vllm'):
        adapter.guard(name)
        step(d,adapter.u,name)
    return True
