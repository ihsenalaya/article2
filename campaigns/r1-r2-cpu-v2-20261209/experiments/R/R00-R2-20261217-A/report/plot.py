"""Figures of the R series from report/slots.csv (final tries, evaluable, denied). Usage: python3 -B plot.py [report_dir]
Writes figures/r-observation.{pdf,png,svg} and figures/r-evidence.{pdf,png,svg}."""
import csv,statistics,sys
from pathlib import Path
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
HERE=Path(__file__).resolve().parent
REPORT=Path(sys.argv[1]) if len(sys.argv)>1 else HERE
CONDITIONS=('poll-500','poll-1000','poll-2000','poll-5000','poll-10000','watch-10000')
LABEL={'poll-500':'poll 0.5 s','poll-1000':'poll 1 s','poll-2000':'poll 2 s','poll-5000':'poll 5 s','poll-10000':'poll 10 s','watch-10000':'watch\n(10 s fallback)'}
ARMS=(('baseline','#257de0','o','baseline (v1.0.0 with probes)'),('revision','#f47230','s','revision'))
INK='#191919';MUTED='#666666';GRID='#e6e6e6'

def load():
    with (REPORT/'slots.csv').open() as f:
        return [r for r in csv.DictReader(f) if r['final']=='1' and r['cls']=='evaluable' and r['outcome']=='denied']

def mids(rows,arm,cond,key):
    out=[]
    for r in rows:
        if r['version']==arm and r['condition']==cond and r[key+'_lo']!='':
            out.append((float(r[key+'_lo'])+float(r[key+'_hi']))/2)
    return out

def quart(v):
    s=sorted(v)
    if len(s)<4:return s[0],statistics.median(s),s[-1]
    q=statistics.quantiles(s,n=4,method='inclusive');return q[0],q[1],q[2]

def panel(ax,rows,key,scale,unit,title,poll_marks):
    import random
    rng=random.Random(20261217)
    for i,cond in enumerate(CONDITIONS):
        for k,(arm,color,marker,_) in enumerate(ARMS):
            v=[x/scale for x in mids(rows,arm,cond,key)]
            if not v:continue
            x0=i+(-0.2 if k==0 else 0.2)
            med=statistics.median(v)
            ax.vlines(x0,min(v),max(v),color=color,lw=1,zorder=2)
            ax.hlines(med,x0-0.09,x0+0.09,color=color,lw=2.2,zorder=4)
            ax.scatter([x0+rng.uniform(-0.05,0.05) for _ in v],v,s=16,color=color,marker=marker,alpha=0.85,linewidths=0,zorder=3)
        if poll_marks and cond.startswith('poll'):
            p=int(cond.split('-')[1])/scale
            ax.hlines(p,i-0.38,i+0.38,color=MUTED,lw=1,linestyles=(0,(3,2)),zorder=0)
    ax.set_xticks(range(len(CONDITIONS)));ax.set_xticklabels([LABEL[c] for c in CONDITIONS],fontsize=8,color=INK)
    ax.set_xlim(-0.6,len(CONDITIONS)-0.4);ax.set_ylim(bottom=0)
    ax.set_ylabel(unit,fontsize=9,color=INK);ax.set_title(title,fontsize=10,color=INK,loc='left')
    ax.grid(axis='y',color=GRID,lw=0.8);ax.set_axisbelow(True)
    for s in ('top','right'):ax.spines[s].set_visible(False)
    for s in ('left','bottom'):ax.spines[s].set_color('#9c9c9c')
    ax.tick_params(colors=INK,labelsize=8)

def legend(ax):
    from matplotlib.lines import Line2D
    h=[Line2D([0],[0],color=c,marker=m,lw=0,markersize=6,label=l) for _,c,m,l in ARMS]
    h.append(Line2D([0],[0],color=MUTED,lw=1,linestyle=(0,(3,2)),label='polling interval'))
    ax.legend(handles=h,fontsize=8,frameon=False,loc='upper left',bbox_to_anchor=(1.01,1.0))

def save(fig,name):
    out=REPORT/'figures';out.mkdir(exist_ok=True)
    for ext in ('pdf','png','svg'):fig.savefig(out/f'{name}.{ext}',dpi=200,bbox_inches='tight',facecolor='white')
    plt.close(fig)

def main():
    rows=load()
    fig,ax=plt.subplots(figsize=(7.2,3.8))
    panel(ax,rows,'observed',1000,'delay from the request (s)','Agent observation of the deletion of the decision, per condition',True)
    legend(ax)
    fig.text(0.01,-0.04,'Four slots per arm and condition, each dot one slot (midpoint of its [lower, upper] interval on the pilot clock; interval widths in the report). Line: median, whisker: range.',fontsize=7,color=MUTED)
    save(fig,'r-observation')
    fig,ax=plt.subplots(figsize=(7.2,3.8))
    panel(ax,rows,'evidence_published',1000,'delay from the request (s)','First revoked evidence report acknowledged by the API server, per condition',False)
    legend(ax)
    fig.text(0.01,-0.04,'The agent signs a report every 30 s in every condition, so the delay follows the report cycle, not the polling interval.',fontsize=7,color=MUTED)
    save(fig,'r-evidence')
    print('figures written')

if __name__=='__main__':main()
