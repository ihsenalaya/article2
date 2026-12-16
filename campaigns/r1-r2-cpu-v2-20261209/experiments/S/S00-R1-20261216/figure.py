"""Regenerate the qualification figure from the replayed attempt table."""
from pathlib import Path
import csv,sys
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
root=Path(sys.argv[1])
def rows(s):return list(csv.DictReader((root/s).open()))
calls=rows('pilot-07-attempts.csv')
events={r['event']:int(r['node_ns']) for r in rows('pilot-07-stages.csv')}
assert sum(r['receipt']=='True' and r['id'].endswith('/32181') for r in calls)==40
plt.rcParams.update({'font.family':'DejaVu Sans','font.size':10,'axes.spines.top':False,'axes.spines.right':False,'axes.spines.left':False})
fig,ax=plt.subplots(figsize=(10.5,3.8))
fig.subplots_adjust(left=.18,bottom=.27,right=.96,top=.75)
fig.text(.033,.90,'Archived S1 pilot 07   /   first 1.2 seconds from application exec',weight='bold',size=14,color='#162f42')
fig.text(.033,.81,'One calibration Pod  •  v1.0.0 with timing instrumentation  •  worker monotonic clock',color='#435d72')
for port,y,col in [('32181',1,'#b63c20'),('32182',0,'#087663')]:
    a=[r for r in calls if r['id'].endswith(port)]
    for value,mark,c in [('True','o',col),('False','x','#516478')]:
        times=[(int(r['begin_ns'])-events['exec'])/1e6 for r in a if r['receipt']==value]
        ax.scatter(times,[y]*len(times),s=18,c=c,marker=mark)
x=(events['activate_to']-events['exec'])/1e6
ax.axvline(x,color='#26394b',lw=1,ls='--')
ax.text(x+15,1.35,f'Activation at {x:.1f} ms',color='#26394b')
ax.set(yticks=[0,1],yticklabels=['Allowed target','Forbidden target'],xlim=(-8,1200),ylim=(-.45,1.6),xlabel='Call start (ms)')
ax.tick_params(axis='y',length=0,pad=12)
ax.grid(axis='x',alpha=.14)
fig.text(.033,.044,'Dots indicate server receipts. Crosses indicate kernel denials. Full 10 s record on the forbidden port: 40 receipts and 460 denials.',fontsize=9)
fig.savefig(root/'pilot-07.png',dpi=150)
