"""Prespecified, block-paired S3 analyses. Pooled effects weight blocks equally."""
from collections import defaultdict
import csv
import json
from math import comb, sqrt
from random import Random
from statistics import median
from evidence import CELLS, check

SEED=2026121604
REPS=10000
PAIRS=[('revision_minus_baseline_'+s,('revision',s),('baseline',s)) for s in ('S1','S2')]
PAIRS+=[('S2_minus_S1_'+v,(v,'S2'),(v,'S1')) for v in ('baseline','revision')]


def wilson(p,n):
    z=1.959963984540054
    d=1+z*z/n
    center=(p+z*z/(2*n))/d
    width=z*sqrt(p*(1-p)/n+z*z/(4*n*n))/d
    return (0 if p==0 else center-width,1 if p==1 else center+width)


def cells(label,observed):
    for version,case in CELLS:
        arm=[z for z in observed if (z['version'],z['condition'])==(version,case)]
        n=len(arm)
        check(n and len({z['block'] for z in arm})==n==len(observed)//4,'unbalanced cell')
        ev=[z for z in arm if z['classification']!='non_evaluable']
        m=len(ev)
        count=sum(z['pre']>0 for z in ev)
        p=count/m if m else None
        lo,hi=wilson(p,m) if m else (None,None)
        result=dict(stratum=label,version=version,condition=case,pods=n,evaluable=m,non_evaluable=n-m,pre_positive=count,
                    proportion=p,wilson_low=lo,wilson_high=hi,post_positive=sum(z['post']>0 for z in ev),
                    valid=sum(z['valid'] is True for z in arm),authorized_and_compliant=sum(z['authorized_and_compliant'] for z in ev),
                    cleanup=sum(z['verified_cleanup'] for z in arm))
        result['calls']=sum(z['calls'] for z in arm)
        for key in ('pre','post','witness','witness_denied','denied','missing','discordant','forbidden_discordant'):
            result[key]=sum(z[key] for z in ev)
        for key in ('max_width_ns','max_local_ns','activation_width_ns'):
            result[key]=max((z[key] for z in ev),default=None)
        result['median_exec_minus_activation_ns']=median(z['exec_minus_activation_ns'] for z in ev) if ev else None
        yield result


def contrasts(items):
    for i in range(0,len(items),4):
        four=items[i:i+4]
        block=four[0]['block']
        series=four[0]['series']
        boot=four[0]['boot']
        check(len(four)==4 and all((z['block'],z['series'],z['boot'])==(block,series,boot) for z in four),'split block')
        outcome={(z['version'],z['condition']):(None if z['classification']=='non_evaluable' else int(z['pre']>0)) for z in four}
        check(sorted(outcome)==CELLS,'block cells')
        diff=lambda l,r:None if outcome[l] is None or outcome[r] is None else outcome[l]-outcome[r]
        yield dict(series=series,boot=boot,block=block,non_evaluable_cells=sum(v is None for v in outcome.values()),
                   **{name:diff(l,r) for name,l,r in PAIRS})


def paired(label,blocks,reps=REPS):
    """Resample the same four-Pod blocks for all contrasts and retain each segment size."""
    groups=defaultdict(list)
    for i,b in enumerate(blocks):
        groups[b['series'],b['boot']].append(i)
    n=len(blocks)
    check(n and len({b['block'] for b in blocks})==n,'non-unique block')
    rng=Random(SEED)
    values={name:[b[name] for b in blocks] for name,_,_ in PAIRS}
    sample={key:[] for key in values}
    estimable=any(len(g)>1 for g in groups.values())
    if estimable:
        for _ in range(reps):
            idx=[rng.choice(g) for g in groups.values() for _ in g]
            for key,arr in values.items():
                usable=[arr[i] for i in idx if arr[i] is not None]
                if usable:sample[key].append(sum(usable)/len(usable))
    for key,arr in values.items():
        usable=[x for x in arr if x is not None]
        k=len(usable)
        a,b=arr.count(1),arr.count(-1)
        discordant=a+b
        prob=min(1.,2*sum(comb(discordant,j) for j in range(min(a,b)+1))/(2**discordant)) if k else None
        draws=sorted(sample[key])
        lo=draws[(len(draws)-1)//40] if draws else None
        hi=draws[len(draws)-1-(len(draws)-1)//40] if draws else None
        yield dict(stratum=label,contrast=key,blocks=k,blocks_total=n,positive=a,negative=b,tied=k-discordant,
                   paired_risk_difference=(a-b)/k if k else None,mc_nemar_exact_two_sided=prob,
                   bootstrap_low=lo,bootstrap_high=hi,bootstrap_draws=len(draws),
                   singleton_strata=sum(len(g)==1 for g in groups.values()),degenerate_interval=lo==hi)


def csv_file(path,records):
    with path.open('x',newline='') as stream:
        writer=csv.DictWriter(stream,fieldnames=records[0].keys(),lineterminator='\n')
        writer.writeheader()
        writer.writerows(records)


def export(path,registry,closed):
    items=registry.items
    blocks=list(contrasts(items))
    grouped=[('all_R4_C',items,blocks)]
    for seg in registry.segments:
        name=seg['series']
        grouped.append((name,[z for z in items if z['series']==name],[b for b in blocks if b['series']==name]))
    arms=[row for label,obs,_ in grouped for row in cells(label,obs)]
    estimates=[row for label,_,obs in grouped for row in paired(label,obs)]
    summary=dict(analysis='R4-H four-Pod blocks',historical_included=0,planned=120,starts=len(items),blocks=len(blocks),
                 evaluable=sum(z['classification']!='non_evaluable' for z in items),
                 non_evaluable=sum(z['classification']=='non_evaluable' for z in items),
                 verified=sum(z['valid'] is True for z in items),cleaned=sum(z['verified_cleanup'] for z in items),
                 calls=sum(z['calls'] for z in items),unattempted=120-len(items),segments=registry.segments,
                 final_checks_required_and_passed=closed,seed=SEED,bootstrap_replicates=REPS)
    path.mkdir(parents=True,exist_ok=False)
    for filename,records in [('evidence',items),('cells',arms),('blocks',blocks),('paired',estimates)]:
        csv_file(path/(filename+'.csv'),records)
    if registry.prerequisites:
        csv_file(path/'namespaces.csv',registry.prerequisites)
        summary['formal_namespace_checks']=sum(p['group']=='records' for p in registry.prerequisites)
        check(summary['formal_namespace_checks']==len(items),'missing formal admission receipt')
    from plot import figure
    figure(path,items,arms[:4],closed)
    (path/'summary.json').write_text(json.dumps(summary,indent=2,sort_keys=True)+'\n')
    from evidence import sha
    sums=[sha(f)+'  '+f.name for f in sorted(path.iterdir()) if f.is_file()]
    (path/'SHA256SUMS').write_text('\n'.join(sums)+'\n')
