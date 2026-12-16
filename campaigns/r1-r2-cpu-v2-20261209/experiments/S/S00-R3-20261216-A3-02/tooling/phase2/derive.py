"""Recompute the qualification-only dispatch phase from within-worker elapsed times."""
from pathlib import Path
import json,re,statistics
root=Path(__file__).resolve().parents[2]
def sample(d):
    m=json.loads((d/'initial.json').read_bytes())
    trace=json.loads((d/'trace-end.json').read_bytes())['trace']
    create,=[s for s in trace if 'cgroup_mkdir' in s and 'level=3 ' in s and m['uid'].replace('-','_') in s]
    t=int(re.search(r' (\d+[.]\d+): ',create)[1].replace('.',''))*1000
    parent=int(re.search(r' id=(\d+) ',create)[1])
    plan=next(l for l in (d/'post-clean.log').read_text().splitlines() if 'startup plan' in l and m['uid'] in l and 'ok=true' in l)
    fields={k:int(v) for k,v in re.findall(r'(\w+)=(\d+)',plan)}
    return dict(name=m['name'],parent_first=parent==fields['leaf'],generation=fields['generation'],delta_ns=fields['from_ns']-t)
source=sample(root.parent/'S00-R3-20261216/challenges/retry')
current=[sample(root/'challenges'/('rgs-check-'+name)) for name in ['71a8c59dfd84','04dfd56bc526','9cf70d42df30']]
early=[s['delta_ns'] for s in current if s['parent_first'] and s['generation']==1]
assert len(early)==2 and source['parent_first'] and source['generation']==2
shift=round((source['delta_ns']-statistics.median(early))/1000000)
assert shift==213
print(json.dumps(dict(source=source,current=current,prior_ms=795,shift_ms=shift,next_ms=795-shift),indent=2))
