"""Generate deterministic vector figures from audited R4-G observations."""
import os
from tempfile import TemporaryDirectory
from evidence import CELLS


def figure(path,items,arms,closed):
    with TemporaryDirectory(dir=path) as d:
        before={k:os.environ.get(k) for k in ('MPLCONFIGDIR','SOURCE_DATE_EPOCH')}
        try:
            os.environ.update(MPLCONFIGDIR=d,SOURCE_DATE_EPOCH='0')
            import matplotlib as mpl
            from matplotlib.figure import Figure
            from matplotlib.patches import Rectangle
            with mpl.rc_context({'svg.hashsalt':'R4-G-S3','font.family':'DejaVu Sans','font.size':9,'pdf.fonttype':42}):
                fig=Figure(figsize=(10.5,3.8))
                ax,m=fig.subplots(1,2,gridspec_kw={'width_ratios':[1.15,1.9]})
                fig.subplots_adjust(left=.18,right=.98,bottom=.24,top=.76,wspace=.31)
                fig.text(.028,.90,'Forbidden-port receipts initiated before activation',fontsize=14,fontweight='bold',color='#192943')
                kind='Full matrix' if closed else 'Descriptive checkpoint'
                fig.text(.028,.826,f'{kind}    |    {len(items)} of 120 Pods ({sum(z["classification"]!="non_evaluable" for z in items)} evaluable)    |    {len(items)//4} of 30 blocks    |    {len({z["series"] for z in items})} segment(s)',color='#3f526a')
                for i,row in enumerate(arms):
                    color='#9f3c24' if row['version']=='baseline' else '#105e6b'
                    ax.plot([row['wilson_low'],row['wilson_high']],[i]*2,lw=2.3,color=color)
                    ax.scatter(row['proportion'],i,color=color,s=41,zorder=3)
                    ax.text(1.09,i,f'{row["pre_positive"]}/{row["pods"]}',ha='left',va='center',color=color)
                    m.add_patch(Rectangle((.5,i-.42),30,.84,facecolor='#f4f4f4',edgecolor='none'))
                for z in items:
                    y=CELLS.index((z['version'],z['condition']))
                    if z['classification']=='non_evaluable':
                        m.add_patch(Rectangle((z['block']-.45,y-.42),.9,.84,facecolor='#ffffff',edgecolor='#7a7a7a',hatch='////',lw=.6))
                    else:
                        m.add_patch(Rectangle((z['block']-.45,y-.42),.9,.84,facecolor='#193d5f' if z['pre'] else '#d3e2ea',edgecolor='none'))
                for last,nxt in zip(items,items[1:]):
                    if last['series']!=nxt['series']:m.axvline(last['block']+.5,color='#995129',lw=1,ls='--')
                for a in (ax,m):
                    a.set_ylim(3.55,-.55)
                    a.set_yticks(range(4))
                    a.tick_params(axis='both',length=0,pad=7)
                    for name in ('top','right','bottom','left'):a.spines[name].set_visible(False)
                ax.set_yticklabels(['Derivative  S1','Derivative  S2','Revision  S1','Revision  S2'])
                ax.set_xlim(-.025,1.29)
                ax.set_xticks([0,.25,.50,.75,1],['0','25','50','75','100'])
                ax.grid(axis='x',color='#dde1e6',lw=.8)
                ax.set_axisbelow(True)
                ax.set_xlabel('Pods with a receipt (%) and 95% Wilson interval',labelpad=9)
                m.set_yticklabels([])
                m.set_xlim(.5,30.5)
                m.set_xticks([1,5,10,15,20,25,30])
                m.set_xlabel('Randomized block',labelpad=9)
                fig.text(.028,.035,'Dark blue marks a receipt. Light blue marks no observed pre-activation receipt. Hatched marks a Pod whose outcome cannot be read. Grey marks unobserved blocks. Dashes separate boots.',fontsize=8)
                for ext in ('svg','pdf'):
                    fig.savefig(path/('effects.'+ext),metadata={'Creator':'RuntimeGuard S3 block audit'})
        finally:
            for k,v in before.items():
                if v is None:os.environ.pop(k,None)
                else:os.environ[k]=v
