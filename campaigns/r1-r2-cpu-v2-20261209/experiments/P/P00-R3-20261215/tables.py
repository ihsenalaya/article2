"""Generate the manuscript table, uncertainty summaries and descriptive intervals."""
import math,statistics,sys,json
from pathlib import Path
from statistics import NormalDist
from crosscheck import read_csv,table,load,here

def wilson(k,n):
    if n==0:return None,None
    z=NormalDist().inv_cdf(.975)
    centre=(k+z*z/2)/(n+z*z)
    half=z*math.sqrt(k*(1-k/n)+z*z/4)/(n+z*z)
    return max(0,centre-half),min(1,centre+half)

def make(analysis,out):
    roster=read_csv(analysis/'trials.csv')
    ratios=read_csv(analysis/'proportions.csv')
    clocks=load(analysis/'clocks.json')
    events=read_csv(analysis/'events.csv')
    counts=read_csv(analysis/'counts.csv')
    proof=read_csv(out/'traceability.csv')
    assert [r['slot'] for r in proof]==[r['slot'] for r in roster]
    aggregate=[]
    fields=['Case','Planned','Sealed','Conclusive','Matching','Contrary','Excluded','Missing','Resumed','Receipt','TCP EPERM','Invalid T vs P','Wilson 95%']
    lines=['| '+' | '.join(fields)+' |','| --- |'+' ---: |'*(len(fields)-1)]
    for case,label in [('rule','Extra rule'),('mode','Audit mode'),('hash','Hash only'),('status','Status revoked')]:
        allrows=[r for r in roster if r['case']==case]
        group=[r for r in allrows if r['clean']=='True']
        assert len(allrows)>0
        count,=[r for r in counts if r['case']==case]
        n=len(group)
        k=sum(r['matches']=='True' for r in group)
        expected=(len(allrows),n,k,n-k,len(allrows)-n)
        assert tuple(int(count[field]) for field in ('sealed','strict_eligible','strict_matches','contrary','flagged'))==expected
        lo,hi=wilson(k,n)
        ratio,=[r for r in ratios if r['subset']=='clean' and r['case']==case]
        assert int(ratio['n'])==n and int(ratio['matches'])==k
        assert abs(float(ratio['wilson95_low'])-lo)<1e-6 and abs(float(ratio['wilson95_high'])-hi)<1e-6
        success=sum(int(r['received']) for r in group)
        blocked=sum(r['client_errno']=='1' for r in group)
        invalid=sum(r['valid']=='False' for r in group)
        aggregate.append(dict(case=case,planned=10,started=len(allrows),sealed=len(allrows),conclusive=n,
             matches=k,contrary=n-k,excluded=len(allrows)-n,missing_records=int(count['started'])-len(allrows),
             resumed=0,unattempted=10-len(allrows),receipt=success,tcp_eperm=blocked,invalid=invalid,
             low=f'{lo:.6f}',high=f'{hi:.6f}'))
        lines.append('| '+' | '.join(map(str,[label,10,len(allrows),n,k,n-k,len(allrows)-n,0,0,
             success,blocked,invalid,f'{lo:.1%}–{hi:.1%}']))+' |')
    table(out/'outcomes.csv',aggregate)
    text='\n'.join(lines)+'\n\nCounts refer to fresh Pods. Receipt and denial refer to the TCP witness after the intervention. A verifier rejection can coexist with a successful connection. Wilson intervals describe the fraction of conclusive trials with the expected outcome on one shared host.\n'
    (out/'outcomes.md').write_text(text)
    bytrial=[]
    for row in roster:
        slot=row['slot']
        bounds=[r for r in events if r['slot']==slot]
        widths=[int(r['width_ns']) for r in bounds if r['width_ns']]
        inv=[r for r in bounds if r['event'].startswith('invalidate-')]
        client,=[r for r in bounds if r['event']=='client-after']
        slack=min([int(client['worker_earliest_ns'])-int(r['worker_latest_ns']) for r in inv],default=None)
        c=clocks[slot]
        bytrial.append(dict(slot=slot,exchanges=c['observed_exchanges'],requested=c['requested_exchanges'],
             events=len(bounds),within_budget=sum(r['usable_50ms']=='True' for r in bounds),
             unbounded=len(bounds)-len(widths),max_width_ns=max(widths,default=None),worker_order_margin_ns=slack,
             minimum_observation_ns=int(row['window_ns']),max_pilot_clock_divergence_ns=c['max_observed_client_clock_interval_difference_ns'],
             max_worker_clock_divergence_ns=c['max_observed_responder_clock_interval_difference_ns']))
    table(out/'timing.csv',bytrial)
    assert sum(r['events'] for r in bytrial)==len(events)
    print(f'{len(aggregate)} cases and {len(bytrial)} timing rows verified')

if __name__=='__main__':make(Path(sys.argv[1]),Path(sys.argv[2]))
