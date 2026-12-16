"""Duration forecast from Q2 wall time. No Azure operations."""
from datetime import datetime
import json,math,statistics
from roster import HERE,roster
Q2=HERE.parents[1]/'experiments/S/S00-R1-20261216-Q2'
def summary(v):
    return dict(n=len(v),mean=round(statistics.mean(v),3),median=round(statistics.median(v),3),
                min=min(v),p95=sorted(v)[math.ceil(.95*len(v))-1],max=max(v))
def forecast():
    history=[json.loads(l) for l in (Q2/'ledger.jsonl').read_text().splitlines()]
    clock=lambda e:datetime.fromisoformat(e['utc'])
    starts=[e for e in history if e['event']=='reserved']
    assert len(starts)==63
    groups={'switch':[],'same':[]}
    for prev,s,nxt in zip(starts,starts[1:],starts[2:]):
        groups['switch' if s['version']!=prev['version'] else 'same'].append(round((clock(nxt)-clock(s)).total_seconds(),3))
    # Includes synchronous publication delays and the S-054 hold. Price first slot as a switch.
    order=roster()
    changes=1+sum(a['version']!=b['version'] for a,b in zip(order,order[1:]))
    seconds={k:summary(v) for k,v in groups.items()}
    predictions={stat:round((changes*seconds['switch'][stat]+(120-changes)*seconds['same'][stat])/60,2) for stat in ['mean','p95','max']}
    rates=json.loads((Q2/'prices.json').read_text())
    price=2*rates['Standard_D4s_v7']['price']['unitPrice']+rates['Standard_D8s_v7']['price']['unitPrice']
    stages=dict(preparation=20,sc09_disappearance=25,sc09_retry=35,controls=12,pilots=8,
        formal_without_switches=105,transitions=65,exports=20,contingency=40,restoration=12,deallocation=18)
    assert sum(stages.values())==360
    return dict(minutes=stages,combined_rate_usd_h=round(price,3),forecast_usd=round(price*6,3),cap_usd=6.50,
        transition_allowances=changes,same_arm_slots=120-changes,historical_inter_start_s=seconds,
        historical_formal_extrapolation_min=predictions,admit_by_minute=140,stop_new_minute=330,confirm_by_minute=360)
if __name__=='__main__':print(json.dumps(forecast(),sort_keys=True,indent=2))
