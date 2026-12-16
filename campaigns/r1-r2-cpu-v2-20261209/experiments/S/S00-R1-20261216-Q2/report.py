"""Regenerate the S summary from all formal starts, including effects on hold, and the frozen roster."""
import csv,json,sys,datetime,statistics,math,hashlib,collections
from pathlib import Path
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
root=Path(__file__).resolve().parent
protocol=root.parents[2]/'protocol'/'S00-R1-20261216'
out=Path(sys.argv[1])
out.mkdir(parents=True,exist_ok=True)
def write(name,items):
    with (out/name).open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=items[0],lineterminator='\n')
        w.writeheader();w.writerows(items)
def ci(k,n):
    if not n:return ['NA','NA']
    z=1.959963984540054
    p=k/n
    h=z*math.sqrt(p*(1-p)/n+z*z/(4*n*n))
    return [round(100*min(1,max(0,(p+z*z/(2*n)+a*h)/(1+z*z/n))),2) for a in [-1,1]]
roster=list(csv.DictReader((protocol/'slots.csv').open()))
events=list(map(json.loads,(root/'ledger.jsonl').read_text().splitlines()))
ordered=[ev['slot'] for ev in events if ev['event']=='reserved']
assert ordered==[r['slot'] for r in roster[:len(ordered)]]
complete={ev['slot']:ev['summary'] for ev in events if ev['event']=='verified'}
metadata=[];intervals=[];slots=[]
for row in roster:
    s=row['slot'];d=root/'analysis'/s
    arm='revision' if row['version']=='revision' else 'v1.0.0 + leaf-cleanup-only'
    status='unattempted'
    if s in ordered:status='incomplete'
    if s in ordered:
        raw=(d/'summary.json').read_bytes()
        if s in complete:assert hashlib.sha256(raw).hexdigest()==complete[s]
        q=json.loads(raw)
        assert q['version']==arm and q['condition']==row['condition']
        assert q['before']==0 and q['calls']==1000 and q['verifier']
        if s in complete:assert q['after']==0
        else:assert s=='S-063' and q['after']==10 and q['pre_receipts']>0 and events[-1]['event']=='hold'
        timeline={r['stage']:int(r['worker_ns']) for r in csv.DictReader((d/'timeline.csv').open())}
        q['creation_to_exec_ns']=timeline['exec']-timeline['created']
        q['sc09']='pass' if s in complete else 'hold'
        calls=list(csv.DictReader((d/'calls.csv').open()))
        assert len(calls)==len({r['marker'] for r in calls})==1000
        for port in ['32181','32182']:
            starts=[int(r['kernel_ns']) for r in calls if r['port']==port]
            assert len(starts)==500
            starts.sort()
            gaps=[(b-a)/1e6 for a,b in zip(starts,starts[1:])]
            intervals.append(dict(slot=s,port=port,count=len(starts),min_ms=min(gaps),median_ms=statistics.median(gaps),max_ms=max(gaps),late_by_period=sum(int(c['kernel_ns'])-int(c['due_ns'])>=20000000 for c in calls if c['port']==port)))
        uncertain=sum(r['result'] in ('unknown','boundary') for r in calls if r['port']=='32181')
        status='effect' if q['pre_receipts'] else ('inconclusive' if uncertain or q['post_receipts'] else 'no_observed_effect')
        metadata.append(dict(**q,classification=status))
    slots.append(dict(slot=s,block=row['block'],version=arm,condition=row['condition'],status=status,sc09=q['sc09'] if s in ordered else 'NA'))
write('slots.csv',slots)
write('trials.csv',metadata)
write('cadence.csv',intervals)
assert len({r['uid'] for r in metadata})==len({r['trial'] for r in metadata})==len(metadata)
results=[]
for arm in ['v1.0.0 + leaf-cleanup-only','revision']:
    for case in ['S1','S2']:
        def select(r):return r['version']==arm and r['condition']==case
        total=collections.Counter(r['status'] for r in slots if select(r))
        observed=list(filter(select,metadata))
        k=total['effect'];n=k+total['no_observed_effect']
        lo,hi=ci(k,n)
        result=dict(version=arm,condition=case,planned=30,reserved=30-total['unattempted'],unattempted=total['unattempted'],
            started=len(observed),suspended=0,creation_failed=0,reruns=0,sc09_hold=sum(x['sc09']=='hold' for x in observed),verified=sum(x['sc09']=='pass' for x in observed),inconclusive=total['inconclusive'],evaluable=n,effects=k,
            effect_rate_pct=round(100*k/n,2) if n else 'NA',wilson_low_pct=lo,wilson_high_pct=hi)
        for key in ('calls','allowed','denied','pre_receipts','post_receipts','unobserved','boundary'):
            result[key]=sum(x[key] for x in observed)
        for metric in ('first_protection_ns','creation_to_exec_ns','first_denial_ns','exec_minus_activation_ns','max_width_ns'):
            v=[x[metric] for x in observed]
            result[metric[:-3]+'_n']=len(v)
            for name,fn in [('min',min),('median',statistics.median),('max',max)]:
                result[metric[:-3]+'_'+name+'_ms']=round(fn(v)/1e6,6) if v else 'NA'
        results.append(result)
write('summary.csv',results)
fig,(left,right)=plt.subplots(1,2,figsize=(11,4.2),gridspec_kw={'width_ratios':[1,1.3]})
fig.subplots_adjust(left=.16,right=.97,bottom=.24,top=.75,wspace=.3)
for i,r in enumerate(results):
    y=3-i;c='#ba4929' if i<2 else '#006f68'
    vals=[x['exec_minus_activation_ns']/1e6 for x in metadata if x['version']==r['version'] and x['condition']==r['condition']]
    if r['evaluable']:
        pct=r['effect_rate_pct']
        left.hlines(y,r['wilson_low_pct'],r['wilson_high_pct'],lw=2,color=c)
        left.scatter(pct,y,s=45,c=c)
        left.text(124,y,f"{r['effects']}/{r['evaluable']}",va='center',ha='right',color=c)
    else:left.text(15,y,'No eligible starts',va='center',color=c)
    for j,x in enumerate(vals):right.scatter(x,y+.035*((j*5)%11-5),s=16,color=c,alpha=.72)
for ax in [left,right]:
    ax.set_ylim(-.6,3.7);ax.set_yticks(range(4));ax.grid(axis='x',alpha=.15)
    for side in ['top','right','left']:ax.spines[side].set_visible(False)
    ax.tick_params(axis='y',length=0)
left.set_yticklabels(['Revised  S2','Revised  S1','Derivative  S2','Derivative  S1'])
left.set_xlim(-5,129);left.set_xticks([0,25,50,75,100]);left.set_xlabel('Starts with a pre-activation receipt (%)')
right.set_yticklabels([]);right.axvline(0,color='#344654',lw=1);right.set_xlabel('Application exec minus activation (ms)')
fig.text(.035,.91,'RuntimeGuard   /   startup protection',fontsize=16,weight='bold',color='#17354b')
fig.text(.035,.81,f'{len(metadata)} starts of 120 planned, including S-063 on hold.  Derivative = v1.0.0 + leaf-cleanup-only.  Wilson 95% intervals.',size=10)
fig.text(.035,.045,'S1 without launcher   ·   S2 with launcher   ·   Each point on the right represents a Pod. Negative values indicate exec before activation.',size=9)
fig.savefig(out/'summary.png',dpi=160)
