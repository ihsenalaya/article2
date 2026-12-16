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
    # Add five seconds per slot for SC09 and custody. Ceiling to next five minutes.
    stages={'environment':20,'qualification_including_conflicts':50,'formal':145,
            'publication_and_checks':15,'incident_buffer':40,'release':30}
    assert math.ceil((predictions['p95']+120*5/60)/5)*5==stages['formal']
    assert sum(stages.values())==300
    return dict(allocation_minutes=stages,estimated_usd_4h=round(price*4,3),
                estimated_usd_5h=round(price*5,3),proposed_compute_cap_usd=6,
                price_observations_utc={k:d['utc'] for k,d in rates.items()},historical_inter_start_seconds=seconds,transition_slots=changes,same_arm_slots=120-changes,
                formal_minutes=predictions,rate_usd_hour=round(price,3),
                observed_first_to_hold_minutes=round((clock(history[-1])-clock(starts[0])).total_seconds()/60,2))
if __name__=='__main__':print(json.dumps(forecast(),indent=2))
