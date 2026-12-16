"""Read-only inventory of historical audit records. Never pool them into S."""
from pathlib import Path
import hashlib,json,statistics
root=Path(__file__).resolve().parents[4]
out={}
for f in sorted((root/'artifacts/experiments/closure/raw').glob('a[1-5]-*.jsonl')):
    raw=f.read_bytes()
    rows=list(map(json.loads,raw.splitlines()))
    rec=out[f.name]=dict(sha256=hashlib.sha256(raw).hexdigest(),records=len(rows))
    if f.name[:2] in ('a1','a2','a3'):
        d=[r['delta_pr_ns'] for r in rows if isinstance(r.get('delta_pr_ns'),int)]
        rec.update(measured=len(d),missing=len(rows)-len(d),over_100ms=sum(v>100000000 for v in d),negative=sum(v<0 for v in d))
        if f.name.startswith('a2'):
            rec['delay_ms']={}
            for level in sorted({r['delay_ms'] for r in rows}):
                v=[r['delta_pr_ns'] for r in rows if r['delay_ms']==level and isinstance(r.get('delta_pr_ns'),int)]
                rec['delay_ms'][level]=dict(count=len(v),median_ns=statistics.median(v),max_ns=max(v))
    elif f.name.startswith('a4'):
        rec['before_ready_flag_false']=sum(r['operation_observed_before_policy_ready'] is False for r in rows)
    else:
        rec['unknown_no_policy_or_report']=sum(r['workload_self_reported_result']=='unknown' and not r['runtimesecuritypolicy_exists'] and not r['runtimeplacementevidence_exists'] for r in rows)
print(json.dumps(out,indent=2))
