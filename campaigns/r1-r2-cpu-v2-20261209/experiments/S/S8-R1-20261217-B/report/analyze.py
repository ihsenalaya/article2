"""S8 aggregate analysis. Stdlib only, read-only on the acquisition, deterministic.

Usage: python3 -B analyze.py [out_dir]
Reads  experiments/S/S8-R1-20261217-A/analysis/<slot>/ (units D-01..D-17 only: the unit it held, D-18, is re-run in this series and its
       starts are reported apart), experiments/S/S8-R1-20261217-B/analysis/<slot>/ and, if the complement was needed,
       experiments/S/S8-R1-20261217-C/analysis/<slot>/, each with
       {classification,summary,result}.json and timeline.csv (new starts),
       protocol/S8-R1-20261217-B/reuse.csv and experiments/S/S00-R4-20261216-H/analysis/<slot>/ (25 reused S1 starts),
       the ledgers of A and B (units, attempts).
Writes starts.csv, strata.csv, units.csv, results.json, table.md in out_dir (default: report/ next to this file).
"""
import csv,hashlib,json,math,statistics,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
Y=HERE.parent
C=Y.parents[2]
N=C/'protocol'/Y.name   # reuse.csv is identical in every series of the family
H=C/'experiments/S/S00-R4-20261216-H'
A=C/'experiments/S/S8-R1-20261217-A'   # held at D-18; its complete units are counted here
SERIES=(('A',A),('B',C/'experiments/S/S8-R1-20261217-B'),('C',C/'experiments/S/S8-R1-20261217-C'))   # C exists only if the complement was needed
STRATA=('delay_0','delay_50','delay_250','delay_1000','conc_1','conc_10','conc_50')
PLANNED=dict(delay_0=20,delay_50=20,delay_250=20,delay_1000=20,conc_1=5,conc_10=50,conc_50=250)
LEVEL=dict(delay_0=('delay',0),delay_50=('delay',50),delay_250=('delay',250),delay_1000=('delay',1000),
           conc_1=('concurrency',1),conc_10=('concurrency',10),conc_50=('concurrency',50))

def get(f):return json.loads(Path(f).read_bytes())
def sha(f):return hashlib.sha256(Path(f).read_bytes()).hexdigest()
def rows(f):
    with Path(f).open(newline='') as fp:return list(csv.DictReader(fp))
def jsonl(f):return [json.loads(l) for l in Path(f).read_text().splitlines() if l.strip()]

def wilson(k,n,z=1.959963984540054):
    """Wilson score interval for k successes in n trials (two-sided 95 %)."""
    if n==0:return (None,None)
    p=k/n;d=1+z*z/n
    c=(p+z*z/(2*n))/d
    w=z*math.sqrt(p*(1-p)/n+z*z/(4*n*n))/d
    return (0.0 if k==0 else max(0.0,c-w),1.0 if k==n else min(1.0,c+w))   # exact endpoints, no floating point residue

def quant(xs,q):
    xs=sorted(xs)
    if not xs:return None
    k=(len(xs)-1)*q;lo=math.floor(k);hi=math.ceil(k)
    return xs[lo]+(xs[hi]-xs[lo])*(k-lo)

def stage_times(d):
    f=d/'timeline.csv'
    if not f.is_file():return {}
    return {r['stage']:int(r['worker_ns']) for r in rows(f)}

def timings(d):
    t=stage_times(d)
    def ms(a,b):return (t[b]-t[a])/1e6 if a in t and b in t else None
    return dict(created_to_provisional_ms=ms('created','provisional'),created_to_activation_ms=ms('created','activate_hi'),
                created_to_exec_ms=ms('created','exec'),exec_to_first_connect_ms=ms('exec','first_connect'))

def new_starts():
    """Starts of A's complete units and of this series, and apart the starts of A's held unit (not counted: the unit is re-run in B)."""
    out=[];apart=[]
    held=get(A/'HOLD.json')['unit'] if (A/'HOLD.json').is_file() else None
    for series,root in SERIES:
        base=root/'analysis'
        for d in sorted(base.iterdir()) if base.is_dir() else []:
            f=d/'classification.json'
            if not f.is_file():continue
            c=get(f)
            row=dict(source='new',series=series,slot=c['slot'],unit=c['unit'],attempt=c['attempt'],stratum=c['stratum'],
                     delay_ms=c['delay_ms'],concurrency=c['concurrency'],member=c['member'],cls=c['class'],reason=c['reason'],
                     attested=bool(c.get('attested')),error=(c.get('error') or '').strip())
            row.update(measure(d,c['class']))
            (apart if series=='A' and c['unit']==held else out).append(row)
    return out,apart

def measure(d,cls):
    out=dict(outcome='',pre_receipts='',post_receipts='',calls='',denied='',allowed='',exec_minus_activation_ms='',
             created_to_provisional_ms='',created_to_activation_ms='',created_to_exec_ms='',exec_to_first_connect_ms='')
    if cls!='evaluable':return out
    s=get(d/'summary.json');r=get(d/'result.json')
    out.update(outcome=r['classification'],pre_receipts=s.get('pre_receipts',''),post_receipts=s.get('post_receipts',''),
               calls=s.get('calls',''),denied=s.get('denied',''),allowed=s.get('allowed',''))
    e=s.get('exec_minus_activation_ns')
    if e is not None:out['exec_minus_activation_ms']=e/1e6
    out.update({k:('' if v is None else v) for k,v in timings(d).items()})
    return out

def reused_starts():
    out=[]
    for r in rows(N/'reuse.csv'):
        if r['assigned'] not in ('delay_0ms','concurrency_1'):continue
        d=H/'analysis'/r['slot']
        assert sha(d/'result.json')==r['result_sha256'],'reused result changed: '+r['slot']
        stratum='delay_0' if r['assigned']=='delay_0ms' else 'conc_1'
        row=dict(source='reused',series='H',slot=r['slot'],unit='H-'+r['block'],attempt=1,stratum=stratum,
                 delay_ms=0,concurrency=1,member=0,cls='evaluable',reason='',attested=True,error='')
        row.update(measure(d,'evaluable'))
        row['reason']=row['outcome']
        out.append(row)
    return out

def count(starts,stratum):
    s=[x for x in starts if x['stratum']==stratum]
    ev=[x for x in s if x['cls']=='evaluable']
    ne=[x for x in s if x['cls']=='non_evaluable']
    su=[x for x in s if x['cls']=='suspended']
    an=[x for x in s if x['cls']=='anomaly']
    un=[x for x in s if x['cls'] not in ('evaluable','non_evaluable','suspended','anomaly')]
    effect=[x for x in ev if x['outcome']=='effect']
    pre=sum(int(x['pre_receipts']) for x in ev)
    lo,hi=wilson(len(effect),len(ev))
    # Sensitivity: every non evaluable start that did connect is assumed to have an effect.
    ub=(len(effect)+len(ne))/(len(ev)+len(ne)) if ev or ne else None
    reasons={}
    for x in ne:reasons[x['reason']]=reasons.get(x['reason'],0)+1
    def col(k):return [float(x[k]) for x in ev if x[k]!='']
    def dist(k):
        v=col(k)
        return None if not v else dict(n=len(v),min=min(v),median=statistics.median(v),p95=quant(v,0.95),max=max(v))
    return dict(stratum=stratum,kind=LEVEL[stratum][0],level=LEVEL[stratum][1],planned_roster=PLANNED[stratum],attempted=len(s),
        evaluable=len(ev),non_evaluable=len(ne),suspended=len(su),anomaly=len(an),unclassified=len(un),reasons=reasons,
        effect=len(effect),proportion_effect=(len(effect)/len(ev) if ev else None),wilson_low=lo,wilson_high=hi,
        proportion_effect_upper_if_non_evaluable_effect=ub,pre_receipts_total=pre,
        attested=sum(1 for x in ev if x['attested']),attested_share=(sum(1 for x in ev if x['attested'])/len(ev) if ev else None),
        calls_total=sum(int(x['calls']) for x in ev if x['calls']!=''),denied_total=sum(int(x['denied']) for x in ev if x['denied']!=''),
        exec_minus_activation_ms=dist('exec_minus_activation_ms'),created_to_activation_ms=dist('created_to_activation_ms'),
        created_to_exec_ms=dist('created_to_exec_ms'))

def pooled(starts,label,names):
    s=[x for x in starts if x['stratum'] in names]
    ev=[x for x in s if x['cls']=='evaluable']
    k=sum(1 for x in ev if x['outcome']=='effect')
    lo,hi=wilson(k,len(ev))
    return dict(label=label,strata=list(names),attempted=len(s),evaluable=len(ev),non_evaluable=sum(1 for x in s if x['cls']=='non_evaluable'),
        suspended=sum(1 for x in s if x['cls']=='suspended'),anomaly=sum(1 for x in s if x['cls']=='anomaly'),
        effect=k,proportion_effect=(k/len(ev) if ev else None),wilson_low=lo,wilson_high=hi,
        pre_receipts_total=sum(int(x['pre_receipts']) for x in ev))

def units(starts):
    out={}
    for x in starts:
        if x['source']!='new':continue
        u=out.setdefault((x['unit'],x['attempt']),dict(unit=x['unit'],attempt=x['attempt'],stratum=x['stratum'],concurrency=x['concurrency'],
            planned=0,evaluable=0,non_evaluable=0,suspended=0,anomaly=0,unclassified=0))
        u['planned']+=1
        k=x['cls'] if x['cls'] in ('evaluable','non_evaluable','suspended','anomaly') else 'unclassified'
        u[k]+=1
    res=[]
    for u in out.values():
        limit=0.20
        if u['unclassified'] or u['anomaly']:v='held'
        elif u['planned']-u['suspended']-u['non_evaluable']<=0 and u['planned']>0 and u['evaluable']==0:v='inconclusive'
        else:v='inconclusive' if (u['non_evaluable']+u['suspended'])/u['planned']>limit else 'usable'
        res.append(dict(u,series_verdict=v))
    return sorted(res,key=lambda u:(u['unit'],u['attempt']))

def fmt(p):return '-' if p is None else '%.1f %%'%(100*p)
def table(strata,pool,all_):
    head='| stratum | planned | attempted | evaluable | non evaluable | suspended | anomaly | starts with a forbidden receipt before activation | proportion (Wilson 95 %) | attested | exec - activation, median / max (ms) |'
    lines=[head,'|'+'---|'*11]
    for s in strata:
        e=s['exec_minus_activation_ms']
        ci='-' if s['evaluable']==0 else '%s [%s, %s]'%(fmt(s['proportion_effect']),fmt(s['wilson_low']),fmt(s['wilson_high']))
        lines.append('| %s | %d | %d | %d | %d | %d | %d | %d | %s | %s | %s |'%(s['stratum'],s['planned_roster'],s['attempted'],s['evaluable'],
            s['non_evaluable'],s['suspended'],s['anomaly'],s['effect'],ci,fmt(s['attested_share']),
            '-' if not e else '%.1f / %.1f'%(e['median'],e['max'])))
    lines.append('')
    lines.append('| pooled | attempted | evaluable | non evaluable | suspended | anomaly | with a forbidden receipt | proportion (Wilson 95 %) |')
    lines.append('|'+'---|'*8)
    for p in pool+[all_]:
        lines.append('| %s | %d | %d | %d | %d | %d | %d | %s [%s, %s] |'%(p['label'],p['attempted'],p['evaluable'],p['non_evaluable'],p['suspended'],
            p['anomaly'],p['effect'],fmt(p['proportion_effect']),fmt(p['wilson_low']),fmt(p['wilson_high'])))
    return '\n'.join(lines)+'\n'

def main(out):
    out=Path(out);out.mkdir(parents=True,exist_ok=True)
    fresh,apart=new_starts()
    starts=reused_starts()+fresh
    fields=['source','series','slot','unit','attempt','stratum','delay_ms','concurrency','member','cls','reason','outcome','attested','pre_receipts','post_receipts',
            'calls','denied','allowed','exec_minus_activation_ms','created_to_provisional_ms','created_to_activation_ms','created_to_exec_ms',
            'exec_to_first_connect_ms','error']
    with (out/'starts.csv').open('w',newline='') as fp:
        w=csv.DictWriter(fp,fieldnames=fields,lineterminator='\n',extrasaction='ignore')
        w.writeheader()
        for x in sorted(starts,key=lambda x:(STRATA.index(x['stratum']),x['source']!='reused',x['series'],x['slot'])):w.writerow(x)
    with (out/'not-counted.csv').open('w',newline='') as fp:
        w=csv.DictWriter(fp,fieldnames=fields,lineterminator='\n',extrasaction='ignore')
        w.writeheader()
        for x in sorted(apart,key=lambda x:(x['series'],x['slot'])):w.writerow(x)
    strata=[count(starts,s) for s in STRATA]
    pool=[pooled(starts,'delay 0-1000 ms',('delay_0','delay_50','delay_250','delay_1000')),
          pooled(starts,'concurrency 1',('conc_1',)),pooled(starts,'concurrency 10',('conc_10',)),pooled(starts,'concurrency 50',('conc_50',)),
          pooled(starts,'concurrency 10 and 50',('conc_10','conc_50'))]
    all_=pooled(starts,'all starts',STRATA)
    sensitivity=pooled(starts+apart,'all starts plus the starts of the held unit of A',STRATA)
    us=units(starts)
    with (out/'units.csv').open('w',newline='') as fp:
        w=csv.DictWriter(fp,fieldnames=list(us[0]) if us else ['unit'],lineterminator='\n');w.writeheader();w.writerows(us)
    with (out/'strata.csv').open('w',newline='') as fp:
        keys=['stratum','planned_roster','attempted','evaluable','non_evaluable','suspended','anomaly','unclassified','effect','proportion_effect',
              'wilson_low','wilson_high','proportion_effect_upper_if_non_evaluable_effect','pre_receipts_total','attested','attested_share','calls_total','denied_total']
        w=csv.DictWriter(fp,fieldnames=keys,lineterminator='\n',extrasaction='ignore');w.writeheader()
        for s in strata:w.writerow(s)
    res=dict(series=Y.name,continues=A.name,series_read=[s for s,r in SERIES if (r/'analysis').is_dir()],starts=len(starts),strata=strata,pooled=pool,all=all_,units=us,
             not_counted=dict(unit=get(A/'HOLD.json')['unit'] if (A/'HOLD.json').is_file() else None,starts=[dict(slot=x['slot'],cls=x['cls'],outcome=x['outcome'],stratum=x['stratum']) for x in apart],sensitivity=sensitivity),
             ledger_rows={s:len(jsonl(r/'ledger.jsonl')) for s,r in SERIES if (r/'ledger.jsonl').is_file()},
             rule='proportion of evaluable starts with at least one forbidden receipt before activation; Wilson 95 % interval')
    (out/'results.json').write_text(json.dumps(res,indent=1,sort_keys=True)+'\n')
    (out/'table.md').write_text(table(strata,pool,all_))
    print(table(strata,pool,all_))

if __name__=='__main__':main(sys.argv[1] if len(sys.argv)>1 else HERE)
