"""Produce the T appendix from frozen trial classifications and observed ages."""
import csv,math,sys,os
from pathlib import Path
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from matplotlib.lines import Line2D
os.environ['SOURCE_DATE_EPOCH']='1797379200'
plt.rcParams.update({'pdf.fonttype':42,'svg.fonttype':'none','svg.hashsalt':'rg-t-20261216',
                     'font.family':'DejaVu Sans','axes.spines.top':False,'axes.spines.right':False,
                     'axes.spines.left':False,'axes.spines.bottom':False,'text.color':'#122d42',
                     'axes.labelcolor':'#233e54','xtick.color':'#476379','ytick.color':'#122d42'})
path=Path(sys.argv[1])
rows=list(csv.DictReader((path/'trials.csv').open()))
stats=list(csv.DictReader((path/'counts.csv').open()))
ink,teal,muted,orange='#152F46','#007B72','#51697C','#B7571D'
fig=plt.figure(figsize=(11.8,5.7))
fig.text(.04,.915,'T   /   Attribution and integrity of signed reports',fontsize=17,fontweight='bold')
fig.text(.04,.849,f'{len(rows)} fresh Pods   ·   Two CPU workers   ·   Independent pilot   ·   Ed25519',fontsize=10,color=muted)
ax=fig.add_axes([.036,.49,.93,.29])
ax.set_xlim(0,1)
ax.set_ylim(-.5,3.55)
ax.set_axis_off()
heads=[(.01,'Intervention'),(.30,'Valid control'),(.47,'Expected rejection'),(.67,'Other rejection'),(.83,'Accepted'),(.945,'Unclear')]
for x,t in heads:ax.text(x,3,t,ha='left' if x==.01 else 'center',fontsize=10,weight='bold',va='center')
for j,(s,label) in enumerate(zip(stats,['B signs for A','Retired shared key','Counter changed in API'])):
    y=2-j
    if not j%2:ax.axhspan(y-.47,y+.47,color='#EDF4F6')
    ax.text(.01,y,label,va='center',fontsize=10)
    for (x,_),k in zip(heads[1:],['positive','expected','other_rejection','unexpected_accept','unevaluated']):
        ax.text(x,y,f"{s[k]}/{s['planned']}",ha='center',va='center',fontsize=10,
                color=teal if k in ['positive','expected'] else ink,weight='bold')
fig.text(.043,.409,'Observed ages at challenge verification',fontsize=11,fontweight='bold')
ax=fig.add_axes([.08,.157,.86,.19])
for i,(k,label,color,marker) in enumerate([('age_s','Report',ink,'o'),('heartbeat_s','Heartbeat',teal,'s'),('auth_s','Authorization sync',orange,'^')]):
    x=[int(r['slot'][2:])+(i-1)*.21 for r in rows if r[k]!='NA']
    y=[int(r[k]) for r in rows if r[k]!='NA']
    ax.scatter(x,y,s=19,c=color,marker=marker,label=label,zorder=3)
ax.legend(frameon=False,ncol=3,loc='lower right',bbox_to_anchor=(1.03,1.14),fontsize=9,handletextpad=.2)
ax.set_xlim(.4,30.6)
ax.set_xticks([1,5,10,15,20,25,30])
ax.set_ylim(-.42,max(5.3,max(int(r[k]) for r in rows for k in ['age_s','heartbeat_s','auth_s'] if r[k]!='NA')+.5))
ax.yaxis.set_major_locator(matplotlib.ticker.MaxNLocator(5,integer=True))
ax.set_ylabel('Seconds',fontsize=9)
ax.grid(axis='y',color='#D7E2EA')
ax.tick_params(length=0,labelsize=9)
fig.text(.04,.04,'Trial order 1–30. Age limits are 45 s for report and heartbeat, 15 s for authorization sync. Ages are not propagation delays.',size=9,color=muted)
for ext in ('pdf','png','svg'):
    fig.savefig(path/('attribution.'+ext),dpi=185,metadata={'Creator':'RuntimeGuard T'})
svg=path/'attribution.svg'
svg.write_text(''.join(line.rstrip()+'\n' for line in svg.read_text().splitlines()))
