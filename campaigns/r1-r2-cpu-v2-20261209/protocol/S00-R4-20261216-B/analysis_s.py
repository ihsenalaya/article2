"""Regenerate S tables and manuscript graphics. A partial set carries its own denominator."""
import math,statistics,collections,csv,sys
from policy_s import *
def wilson(k,n):
    if not n:return None,None
    z=1.959963984540054
    return tuple(max(0,min(1,(k+z*z/2+s*z*math.sqrt(k*(1-k/n)+z*z/4))/(n+z*z))) for s in (-1,1))
def table(path,items):
    with path.open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=list(items[0]),lineterminator='\n');w.writeheader();w.writerows(items)
def render(data,out,title):
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    matplotlib.rcParams.update({'svg.hashsalt':'runtimeguard-s','pdf.fonttype':42,'font.size':9})
    out.mkdir(exist_ok=True,parents=True)
    records=[];groups=[]
    for arm,version in REFERENCES.items():
        for case in ('S1','S2'):
            label=('Derivative' if arm=='baseline' else 'Revision')+' '+case
            x=[r for r in data if r['version']==version and r['condition']==case]
            k=sum(r['classification']=='effect' for r in x)
            n=k+sum(r['classification']=='no_observed_effect' for r in x)
            lo,hi=wilson(k,n)
            entry=dict(group=label,planned=30,observed=len(x),evaluable=n,effects=k,lower=lo,upper=hi,
                inconclusive=len(x)-n,held=sum(not r['verified_cleanup'] for r in x),
                pre_receipts=sum(r['pre_receipts'] for r in x),post_receipts=sum(r['post_receipts'] for r in x))
            for metric in ('creation_to_exec_ns','first_protection_ns','first_denial_ns','exec_minus_activation_ns'):
                v=[r[metric] for r in x if r[metric] is not None]
                entry[metric+'_n']=len(v)
                for fn in (min,statistics.median,max):entry[metric+'_'+fn.__name__]=fn(v) if v else None
            groups.append(entry)
            for r in x:records.append(dict(r,group=label,version=r.get('actual_reference',r['version'])))
    table(out/'summary.csv',groups)
    if records:table(out/'points.csv',records)
    fig,ax=plt.subplots(figsize=(6.8,2.95))
    fig.subplots_adjust(left=.21,right=.91,bottom=.24,top=.75)
    for i,r in enumerate(groups):
        k,n=r['effects'],r['evaluable']
        if n:
            ax.hlines(3-i,100*r['lower'],100*r['upper'],color='#213d57',lw=2)
            ax.scatter(100*k/n,3-i,marker='o' if i<2 else 's',s=44,color='#933a17' if i<2 else '#006653',zorder=3)
        ax.text(123,3-i,f'{k}/{n}' if n else 'NA',ha='right',va='center')
    ax.set_yticks(range(4),[r['group'] for r in groups[::-1]])
    ax.set_xlim(-4,126);ax.set_ylim(-.5,3.5);ax.set_xticks([0,25,50,75,100])
    ax.set_xlabel('Starts with a confirmed pre-activation effect (%)')
    ax.spines[['top','right','left']].set_visible(False)
    ax.grid(axis='x',alpha=.16);ax.tick_params(axis='y',length=0)
    fig.text(.035,.90,title,fontsize=11,weight='bold')
    fig.text(.035,.80,'S1 without launcher    /    S2 with launcher    /    Wilson 95% intervals')
    for ext in ['pdf','svg','png']:
        kw={'pdf':{'CreationDate':None,'ModDate':None},'svg':{'Date':None},'png':{}}[ext]
        fig.savefig(out/('effects.'+ext),metadata=kw,dpi=160)
    plt.close(fig)
    (out/'caption.txt').write_text(title+'\nThe denominator is the number of evaluable Pods. Each Pod contributes once if a forbidden marker was received from a connect initiated before activation. Whiskers show descriptive Wilson 95% intervals. S1 omits the launcher. S2 uses it. See points.csv for individual IDs and held records.\n')
def historical(out):
    data=[]
    for p in (Q2/'analysis').glob('S-*/summary.json'):
        s=get(p)
        s['version']=REFERENCES['revision' if s['version']=='revision' else 'baseline']
        t={r['stage']:int(r['worker_ns']) for r in csv.DictReader((p.parent/'timeline.csv').open())}
        s.update(creation_to_exec_ns=t['exec']-t['created'],verified_cleanup=s['after']==0,
            classification=disposition(list(csv.DictReader((p.parent/'calls.csv').open())))['classification'])
        # This is the original Q2 derivative, never the new binary.
        s['actual_reference']=get(p)['version']
        data.append(s)
    render(sorted(data,key=lambda x:x['slot']),out,'Offline replay of Q2 only    /    63 starts including S-063 on hold')
    for row in csv.DictReader((out/'points.csv').open()):
        require(row['actual_reference']==get(Q2/'analysis'/row['slot']/'summary.json')['version'],'wrong label')
    for new,old in zip(csv.DictReader((out/'summary.csv').open()),csv.DictReader((Q2/'analysis/summary.csv').open())):
        for key in ('effects','evaluable','pre_receipts','post_receipts'):require(new[key]==old[key],key)
if __name__=='__main__':historical(Path(sys.argv[1]))
