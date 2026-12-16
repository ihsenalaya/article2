"""Recompute the qualification-only dispatch phase from within-worker elapsed times."""
from pathlib import Path
import json,re,statistics
root=Path(__file__).resolve().parents[1]
def sample(d):
    m=json.loads((d/'initial.json').read_bytes())
    trace=json.loads((d/'trace-end.json').read_bytes())['trace']
    create,=[s for s in trace if 'cgroup_mkdir' in s and 'level=3 ' in s and m['uid'].replace('-','_') in s]
    t=int(re.search(r' (\d+[.]\d+): ',create)[1].replace('.',''))*1000
    parent=int(re.search(r' id=(\d+) ',create)[1])
    plan=next(l for l in (d/'post-clean.log').read_text().splitlines() if 'startup plan' in l and m['uid'] in l and 'ok=true' in l)
    fields={k:int(v) for k,v in re.findall(r'(\w+)=(\d+)',plan)}
    return dict(name=m['name'],parent_first=parent==fields['leaf'],generation=fields['generation'],delta_ns=fields['from_ns']-t)
source=sample(root.parent/'S00-R3-20261216-A3-02/challenges/retry')
current=[sample(root/'challenges'/('rgs-check-'+name)) for name in ['76d79ce4a2de','f59894f6f989']]
assert source['generation']==2 and source['parent_first']
assert all(not x['parent_first'] and 1e9<x['delta_ns']<2e9 for x in current)
# Periodic resync on the baseline. Estimate the phase modulo one second.
phase=statistics.median(s['delta_ns']%1_000_000_000 for s in current)
shift=round((source['delta_ns']-phase)/1e6)
print(json.dumps(dict(source=source,current=current,prior_ms=582,shift_ms=shift,next_ms=(582-shift)%1000),indent=2))
