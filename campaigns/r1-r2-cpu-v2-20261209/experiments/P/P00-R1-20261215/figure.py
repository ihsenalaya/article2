"""Generate the P appendix figure from the per-slot audit without changing raw data."""
import csv,math,sys,os
from pathlib import Path
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from matplotlib.lines import Line2D
os.environ['SOURCE_DATE_EPOCH']='1797292800'
plt.rcParams.update({'pdf.fonttype':42,'svg.fonttype':'none','svg.hashsalt':'rg-p-20261215',
                     'font.family':'DejaVu Sans','axes.spines.top':False,'axes.spines.right':False,
                     'axes.spines.left':False,'axes.spines.bottom':False,'text.color':'#122d42',
                     'axes.labelcolor':'#233e54','xtick.color':'#476379','ytick.color':'#122d42'})
path=Path(sys.argv[1])
rows=list(csv.DictReader((path/'trials.csv').open()))
cases=['rule','mode','hash','status']
labels=['Extra rule','Audit mode','Hash only','Status revoked']
def interval(n,k):
    z=1.959963984540054
    p=k/n
    center=(p+z*z/(2*n))/(1+z*z/n)
    margin=z*math.sqrt(p*(1-p)/n+z*z/(4*n*n))/(1+z*z/n)
    return max(0,center-margin),min(1,center+margin)
def flag(v):return v=='True'
teal,amber,ink,muted='#007d70','#ac580a','#132f48','#4f677b'
fig,(left,right)=plt.subplots(1,2,figsize=(11.6,4.7),gridspec_kw={'width_ratios':[1.18,1]})
fig.subplots_adjust(left=.147,right=.96,bottom=.30,top=.75,wspace=.31)
fig.text(.032,.908,'P   /   Policy validation and status revocation',size=17,weight='bold',color=ink)
fig.text(.032,.837,f'{len(rows)} fresh Pods   ·   One CPU worker   ·   Linux 6.8.0-1064-azure   ·   Private IPv4 TCP witness',size=10,color=muted)
left.set_title('A    Observed outcomes after intervention',loc='left',size=11,weight='bold',pad=14)
right.set_title('B    Clean-table subset',loc='left',size=11,weight='bold',pad=14)
with (path/'proportions.csv').open('w',newline='') as stream:
    writer=csv.writer(stream,lineterminator='\n')
    writer.writerow(['case','subset','matches','n','wilson95_low','wilson95_high'])
    for j,key in enumerate(cases):
        r=[x for x in rows if x['case']==key]
        clean=[x for x in r if flag(x['clean'])]
        received=sum(int(x['received']) for x in r)
        denied=sum(x['client_errno']=='1' for x in r)
        rejected=sum(not flag(x['valid']) for x in r)
        for i,value in enumerate((received,denied,rejected)):
            left.text(i,j,f'{value}/{len(r)}',ha='center',va='center',weight='bold',
                      size=11,color=ink if value==0 else teal)
        for subset,group in [('target',r),('clean',clean)]:
            k=sum(flag(x['matches']) for x in group)
            n=len(group)
            lo,hi=interval(n,k)
            writer.writerow([key,subset,k,n,f'{lo:.6f}',f'{hi:.6f}'])
        right.plot([lo,hi],[j,j],lw=3,color=teal,solid_capstyle='round')
        right.scatter([k/n],[j],color=teal,s=50,zorder=3)
        right.text(.452,j,f'{k}/{n}',weight='bold',va='center',size=10,color=ink)
        for ax in [left,right]:
            if j%2==0:ax.axhspan(j-.5,j+.5,facecolor='#f0f5f7',zorder=-2)
for ax in [left,right]:
    ax.set_ylim(3.55,-.55);ax.tick_params(length=0,pad=8)
left.set_xlim(-.53,2.52)
left.set_yticks(range(4),labels)
left.set_xticks(range(3),['Server\nreceipt','TCP\nEPERM','Verifier\ninvalid'])
right.set_xlim(.43,1.05);right.set_yticks([]);right.set_xticks([.6,.7,.8,.9,1],['60%','70%','80%','90%','100%'])
right.grid(axis='x',color='#d9e3ea',linewidth=.75,zorder=-1)
fig.text(.032,.13,'A    A hash discrepancy can invalidate a signed report while the local TCP operation still succeeds.',size=9.4,color=ink)
fig.text(.032,.066,'B    Expected outcomes with 95% Wilson intervals. Block 1 is flagged for unrelated stale rules. Shared-host intervals are descriptive.',size=9.1,color=muted)
for ext in ('svg','pdf','png'):
    fig.savefig(path/('policy-outcomes.'+ext),dpi=220)
svg=path/'policy-outcomes.svg'
svg.write_text(''.join(line.rstrip()+'\n' for line in svg.read_text().splitlines()))
