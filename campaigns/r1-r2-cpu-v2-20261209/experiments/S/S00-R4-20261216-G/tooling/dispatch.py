"""Estimate a disposable Pod's dispatch phase from within-boot worker intervals only."""
import re
from pathlib import Path
from policy_s import get,require

def derive(folder):
    uid=get(folder/'initial.json')['uid']
    data=get(folder/'trace-end.json')['trace']
    create,=[s for s in data if 'cgroup_mkdir' in s and 'level=3 ' in s and uid.replace('-','_') in s]
    t=re.search(r' (\d+)[.](\d+): ',create)
    start=int(t[1])*10**9+int(t[2].ljust(9,'0'))
    plan=next(l for l in (folder/'post-clean.log').read_text().splitlines() if 'startup plan' in l and uid in l and 'ok=true' in l)
    first=int(re.search(r'from_ns=(\d+)',plan)[1])
    require(first>=start,'worker order')
    delta=first-start
    # Match the 453-459 ms historical parent opportunities, before sandbox attachment.
    return dict(observed_slot=uid,worker_delta_ns=delta,period_ms=1000,target_ms=455,
                initial_ms=582,next_ms=(582+round(delta/1e6)-455)%1000)

def dispatch(here,mode):
    if mode=='disappearance':return dict(initial_ms=582,next_ms=582)
    require(mode=='retry','diagnostic only')
    return derive(here/'challenges'/'disappearance')
