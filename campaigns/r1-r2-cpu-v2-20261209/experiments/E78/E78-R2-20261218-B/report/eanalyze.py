"""E78 aggregate analysis (E7: cost of RuntimeGuard; E8: RuntimeGuard, Tetragon and KubeArmor on the functions they have in common). Stdlib only, read-only on the acquisition, deterministic.

Usage: python3 -B eanalyze.py [out_dir]
Reads  protocol/<series>/slots.csv and, for every try of every position, experiments/E78/<series>/analysis/<slot>/{classification.json,result.json}
       (a retry is `<slot>-r2`; the final try of a position is the one reported, both are kept in the accounting).
Writes slots.csv (accounting), perf.csv (one row per performance slot), paired.csv (one row per block, application and comparison), summary.csv (mean and 95 % interval per comparison),
       resources.csv, probes.csv (one row per probe case, application and configuration), sentinels.csv, tools.csv, results.json, table.md in out_dir (default: report/ next to this file).

Comparisons. Every performance block runs each of the five configurations once per application, in a random order, so a difference is taken inside a block: for application a and block b,
    d(X vs Y) = 100 * (perf[X,a,b] / perf[Y,a,b] - 1)          (perf: requests/s, transactions/s or builds/min: higher is better; a negative d is a cost).
E7 compares C1 (RuntimeGuard, all functions) with C0 (no tool). E8 compares C2 (RuntimeGuard, common functions), C3 (Tetragon) and C4 (KubeArmor) with C0 and with each other.
Per application the interval is the 95 % Student interval of the mean of the d over blocks; the all-applications figure averages the five d of a block first (equal weight per application) and takes
the interval over blocks. Latency (p50, p99) uses the same ratio on the latency (lower is better). The analysis is descriptive: it makes no claim about other applications, kernels or tool versions."""
import csv,json,math,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
Y=HERE.parent
C=Y.parents[2]
N=C/'protocol'/Y.name
ANALYSIS=Y/'analysis'
MAX_ATTEMPTS=2
APPS=('nginx','postgres','redis','inference','compile')
CONFIGS=('C0','C1','C2','C3','C4')
LABEL={'C0':'reference','C1':'RuntimeGuard (all functions)','C2':'RuntimeGuard (common functions)','C3':'Tetragon 1.7.1','C4':'KubeArmor 1.7.8'}
T975=[12.706,4.303,3.182,2.776,2.571,2.447,2.365,2.306,2.262,2.228,2.201,2.179,2.160,2.145,2.131,2.120,2.110,2.101,2.093,2.086,2.080,2.074,2.069,2.064,2.060,2.056,2.052,2.048,2.045,2.042]
COMPARISONS=[('C1','C0'),('C2','C0'),('C3','C0'),('C4','C0'),('C3','C2'),('C4','C2'),('C4','C3')]
def j(path):return json.loads(Path(path).read_text())
def name(row,attempt):return row['slot'] if attempt==1 else '%s-r%d'%(row['slot'],attempt)
def rows_of(p):
    with open(p,newline='') as f:return list(csv.DictReader(f))

def interval(values):
    """Mean, sample standard deviation, 95 % Student half-width."""
    n=len(values)
    if n==0:return dict(n=0,mean=None,sd=None,half=None,lo=None,hi=None)
    m=sum(values)/n
    if n==1:return dict(n=1,mean=m,sd=None,half=None,lo=None,hi=None)
    sd=math.sqrt(sum((v-m)**2 for v in values)/(n-1))
    t=T975[n-2] if n-1<=len(T975) else 1.96
    h=t*sd/math.sqrt(n)
    return dict(n=n,mean=m,sd=sd,half=h,lo=m-h,hi=m+h)

def load():
    roster=rows_of(N/'slots.csv')
    tries=[];final=[]
    for row in roster:
        mine=[]
        for attempt in range(1,MAX_ATTEMPTS+1):
            n=name(row,attempt)
            p=ANALYSIS/n/'classification.json'
            if not p.exists():break
            c=j(p);mine.append(c)
            tries.append(dict(position=row['slot'],slot=n,unit=row['unit'],condition=row['condition'],app=row['app'],kind=row['kind'],attempt=attempt,**{'class':c['class']},reason=c['reason']))
            if c['class']=='evaluable':break
        final.append((row,mine[-1] if mine else None))
    return roster,tries,final

def write_csv(path,rows):
    if not rows:return
    fields=[]
    for r in rows:
        for k in r:
            if k not in fields:fields.append(k)
    with path.open('w',newline='') as f:
        w=csv.writer(f,lineterminator='\n');w.writerow(fields)
        for r in rows:w.writerow([json.dumps(r.get(k),sort_keys=True) if isinstance(r.get(k),(dict,list)) else ('' if r.get(k) is None else r.get(k)) for k in fields])

def fmt(x,d=1,sign=False):
    if x is None:return 'n/a'
    return ('%+.*f' if sign else '%.*f')%(d,x)
def ci(s,d=1):
    if s['mean'] is None:return 'n/a'
    if s['half'] is None:return '%s (n=1)'%fmt(s['mean'],d,True)
    return '%s [%s, %s]'%(fmt(s['mean'],d,True),fmt(s['lo'],d,True),fmt(s['hi'],d,True))

def main(out):
    out.mkdir(parents=True,exist_ok=True)
    roster,tries,final=load()
    slots=[];perf=[];sent=[];toolrows=[];res=[];probes=[];data={}
    for row,c in final:
        base=dict(position=row['slot'],unit=row['unit'],block=row['block'],condition=row['condition'],app=row['app'],kind=row['kind'])
        if c is None or c['class']!='evaluable':
            slots.append(dict(base,slot=c['slot'] if c else '',**{'class':c['class'] if c else 'not run'},reason=c['reason'] if c else ''));continue
        r=j(ANALYSIS/c['slot']/'result.json')
        slots.append(dict(base,slot=c['slot'],**{'class':'evaluable'},reason='complete'))
        data[row['slot']]=dict(row=row,result=r)
        if row['kind']=='perf':
            p=r['perf'];rs=r['resources']
            perf.append(dict(base,slot=c['slot'],perf=p['perf'],p50_ms=p.get('p50_ms'),p99_ms=p.get('p99_ms'),n=p.get('n')))
            res.append(dict(base,slot=c['slot'],host_busy=rs['host_busy'],tool_cores=rs['tool_cores'],tool_mem_mib=rs['tool_mem_mib'],app_cores=rs['app_cores'],app_mem_mib=rs['app_mem_mib'],window_s=rs['window_s']))
            for ph in ('policy','after'):
                for it in r['phases'][ph]['cases']:
                    if it['case'] in ('X1','F1'):sent.append(dict(base,slot=c['slot'],phase=ph,case=it['case'],native=it['native']['v'],policy=it['policy']['v'],outcome=it['outcome'],err=it['policy']['err']))
        else:
            ph=r['phases']['policy']
            for it in ph['cases']:
                probes.append(dict(base,slot=c['slot'],case=it['case'],suffix=it['suffix'],kind=it['kind'],cls=it['cls'],title=it['title'],technique=it['technique'] or '',native=it['native']['v'],policy=it['policy']['v'],
                                   native_effect=it['native']['effect'],policy_effect=it['policy']['effect'],policy_errno=it['policy']['err'],outcome=it['outcome']))
        t=r['tool']
        toolrows.append(dict(base,slot=c['slot'],tool=t.get('tool'),seen=t.get('seen') or t.get('seen_refusals'),report={k:v for k,v in t.items() if k not in ('tool','seen','seen_refusals')}))
    write_csv(out/'slots.csv',slots);write_csv(out/'perf.csv',perf);write_csv(out/'resources.csv',res);write_csv(out/'probes.csv',probes);write_csv(out/'sentinels.csv',sent);write_csv(out/'tools.csv',toolrows)
    # --- accounting
    by_unit={}
    for s in slots:
        u=by_unit.setdefault(s['unit'],dict(planned=0,evaluable=0,other=0));u['planned']+=1
        if s['class']=='evaluable':u['evaluable']+=1
        else:u['other']+=1
    accounting=dict(planned=len(roster),evaluable=sum(1 for s in slots if s['class']=='evaluable'),tries=len(tries),retries=sum(1 for t in tries if t['attempt']>1),
                    not_evaluable=[dict(position=s['position'],slot=s['slot'],unit=s['unit'],cls=s['class'],reason=s['reason']) for s in slots if s['class']!='evaluable'],units=by_unit)
    # --- paired differences
    idx={(p['block'],p['app'],p['condition']):p for p in perf}
    blocks=sorted({p['block'] for p in perf},key=int)
    paired=[]
    for X,Y_ in COMPARISONS:
        for b in blocks:
            for a in APPS:
                x,y=idx.get((b,a,X)),idx.get((b,a,Y_))
                if not (x and y):continue
                row=dict(comparison='%s vs %s'%(X,Y_),block=b,app=a,perf_x=x['perf'],perf_y=y['perf'],d_perf=100*(x['perf']/y['perf']-1))
                for k in ('p50_ms','p99_ms'):
                    if x[k] is not None and y[k] is not None and y[k]>0:row['d_'+k]=100*(x[k]/y[k]-1)
                paired.append(row)
    write_csv(out/'paired.csv',paired)
    summary=[]
    for X,Y_ in COMPARISONS:
        cmp_='%s vs %s'%(X,Y_)
        for a in APPS+('ALL',):
            if a=='ALL':
                per_block={}
                for p in paired:
                    if p['comparison']==cmp_:per_block.setdefault(p['block'],{})[p['app']]=p
                full=[v for v in per_block.values() if len(v)==len(APPS)]
                vals=[sum(x['d_perf'] for x in v.values())/len(APPS) for v in full]
                row=dict(comparison=cmp_,app=a,metric='perf',blocks=len(full),**interval(vals))
                summary.append(row)
                for k in ('d_p50_ms','d_p99_ms'):
                    vv=[sum(x[k] for x in v.values())/len(v) for v in per_block.values() if v and all(k in x for x in v.values()) and len(v)>=3]
                    if vv:summary.append(dict(comparison=cmp_,app=a,metric=k[2:],blocks=len(vv),**interval(vv)))
                continue
            sel=[p for p in paired if p['comparison']==cmp_ and p['app']==a]
            summary.append(dict(comparison=cmp_,app=a,metric='perf',blocks=len(sel),**interval([p['d_perf'] for p in sel])))
            for k in ('d_p50_ms','d_p99_ms'):
                vv=[p[k] for p in sel if k in p]
                if vv:summary.append(dict(comparison=cmp_,app=a,metric=k[2:],blocks=len(vv),**interval(vv)))
    write_csv(out/'summary.csv',summary)
    # --- resources: mean per application and configuration
    resources={}
    for cfg in CONFIGS:
        for a in APPS+('ALL',):
            sel=[r for r in res if r['condition']==cfg and (a=='ALL' or r['app']==a)]
            if not sel:continue
            resources[(cfg,a)]={k:sum(r[k] for r in sel)/len(sel) for k in ('host_busy','tool_cores','tool_mem_mib','app_cores','app_mem_mib')}|dict(n=len(sel))
    # --- probes: per configuration, per case
    compat={}
    for cfg in ('C2','C3','C4'):
        sel=[p for p in probes if p['condition']==cfg]
        tally={}
        for p in sel:
            t=tally.setdefault((p['case'],p['kind']),dict(refused_before_effect=0,forbidden_effect=0,inapplicable=0,witness_failed=0,ok=0,refused=0))
            t[p['outcome']]+=1
        compat[cfg]=tally
    agree=[]
    for a in APPS:
        for case in ('X1','X2','X3','X4','F1','F2','F3','F4','F5'):
            o={cfg:next((p['outcome'] for p in probes if p['condition']==cfg and p['app']==a and p['case']==case),None) for cfg in ('C2','C3','C4')}
            agree.append(dict(app=a,case=case,**o,same=len(set(o.values()))==1 and None not in o.values()))
    write_csv(out/'agreement.csv',agree)
    sentinels={}
    for cfg in CONFIGS[1:]:
        sel=[s for s in sent if s['condition']==cfg]
        sentinels[cfg]=dict(slots=len({s['slot'] for s in sel}),refused=sum(1 for s in sel if s['outcome']=='refused_before_effect'),total=len(sel))
    tools={}
    for cfg in ('C1','C2','C3','C4'):
        sel=[t for t in toolrows if t['condition']==cfg]
        tools[cfg]=len(sel)
    results=dict(series=Y.name,accounting=accounting,summary=summary,resources={'%s/%s'%k:v for k,v in resources.items()},sentinels=sentinels,
                 compat={cfg:{'%s/%s'%k:v for k,v in t.items()} for cfg,t in compat.items()},agreement=dict(cells=len(agree),same=sum(1 for x in agree if x['same'])))
    (out/'results.json').write_text(json.dumps(results,indent=1,sort_keys=True)+'\n')
    # --- the table
    L=[]
    w=L.append
    w('# E78 results\n')
    w('Series %s. Planned positions: %d; evaluable: %d; tries (retries included): %d (retries: %d).\n'%(Y.name,accounting['planned'],accounting['evaluable'],accounting['tries'],accounting['retries']))
    if accounting['not_evaluable']:
        w('Positions without an evaluable try: %s.\n'%', '.join('%s (%s: %s)'%(x['position'],x['cls'],x['reason']) for x in accounting['not_evaluable']))
    w('## E7 - cost of RuntimeGuard (C1 against C0), difference in %, mean over blocks and 95 % interval\n')
    w('| application | throughput | p50 latency | p99 latency | blocks |\n|---|---|---|---|---|')
    for a in APPS+('ALL',):
        g=lambda m,cmp_='C1 vs C0':next((s for s in summary if s['comparison']==cmp_ and s['app']==a and s['metric']==m),None)
        p,l50,l99=g('perf'),g('p50_ms'),g('p99_ms')
        w('| %s | %s | %s | %s | %s |'%(a,ci(p) if p else 'n/a',ci(l50) if l50 else '-',ci(l99) if l99 else '-',p['blocks'] if p else 0))
    w('\nThroughput is requests/s (nginx, redis, inference), transactions/s (postgres) or builds/min (compile); a negative figure is a cost. Latency figures are percentage changes (a positive figure is slower).\n')
    w('## E8 - the common functions: throughput difference in %, all applications (mean of the five applications per block), 95 % interval\n')
    w('| comparison | difference | blocks |\n|---|---|---|')
    for X,Y_ in COMPARISONS:
        s=next((s for s in summary if s['comparison']=='%s vs %s'%(X,Y_) and s['app']=='ALL' and s['metric']=='perf'),None)
        w('| %s (%s) vs %s (%s) | %s | %s |'%(X,LABEL[X],Y_,LABEL[Y_],ci(s) if s else 'n/a',s['blocks'] if s else 0))
    w('\n## Per application, throughput difference in %\n')
    w('| comparison | '+' | '.join(APPS)+' |\n|---|'+'---|'*len(APPS))
    for X,Y_ in COMPARISONS:
        cells=[]
        for a in APPS:
            s=next((s for s in summary if s['comparison']=='%s vs %s'%(X,Y_) and s['app']==a and s['metric']=='perf'),None)
            cells.append(ci(s) if s else 'n/a')
        w('| %s vs %s | %s |'%(X,Y_,' | '.join(cells)))
    w('\n## Resources during the timed load (mean over slots)\n')
    w('| configuration | host busy | tool cores | tool memory (MiB) | application cores | slots |\n|---|---|---|---|---|---|')
    for cfg in CONFIGS:
        r=resources.get((cfg,'ALL'))
        if r:w('| %s %s | %s | %s | %s | %s | %d |'%(cfg,LABEL[cfg],fmt(r['host_busy'],3),fmt(r['tool_cores'],4),fmt(r['tool_mem_mib'],1),fmt(r['app_cores'],2),r['n']))
    w('\n## Do the three tools refuse the same operations? (probe slots, forbidden cases, outcomes over the five applications)\n')
    w('| case | '+' | '.join('%s refused / effect / n.a. / witness'%c for c in ('C2','C3','C4'))+' |\n|---|---|---|---|')
    for case in ('X1','X2','X3','X4','F1','F2','F3','F4','F5'):
        cells=[]
        for cfg in ('C2','C3','C4'):
            t=compat[cfg].get((case,'forbidden'))
            cells.append('%d / %d / %d / %d'%(t['refused_before_effect'],t['forbidden_effect'],t['inapplicable'],t['witness_failed']) if t else 'n/a')
        w('| %s | %s |'%(case,' | '.join(cells)))
    w('\nControls (allowed program and harmless file, before and after the forbidden cases): '+'; '.join('%s: %s'%(cfg,'%d ok, %d refused, %d witness failed'%tuple(sum(t[k] for (c,kd),t in compat[cfg].items() if kd=='control') for k in ('ok','refused','witness_failed'))) for cfg in ('C2','C3','C4'))+'.\n')
    w('Cells where the three tools gave the same outcome: %d of %d.\n'%(results['agreement']['same'],results['agreement']['cells']))
    w('## Sentinel probes in the performance slots (forbidden program and fake credential file, policy and after-load phases)\n')
    w('| configuration | slots | refused before effect | probes |\n|---|---|---|---|')
    for cfg in CONFIGS[1:]:
        s=sentinels[cfg];w('| %s | %d | %d | %d |'%(cfg,s['slots'],s['refused'],s['total']))
    (out/'table.md').write_text('\n'.join(L)+'\n')
    print('\n'.join(L))

if __name__=='__main__':main(Path(sys.argv[1]) if len(sys.argv)>1 else HERE)
