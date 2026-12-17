"""E2 aggregate analysis. Stdlib only, read-only on the acquisition, deterministic.

Usage: python3 -B eanalyze.py [out_dir]
Reads  protocol/E2-R2-20261217-A/slots.csv (the 20 positions, one Pod each, 10 policies each) and, for every try of a position,
       experiments/E2/E2-R2-20261217-A/analysis/<slot>/{classification.json,result.json,operations.csv} (a retry is `<slot>-r2`).
Writes operations.csv, slots.csv, by_class.csv, by_rule.csv, by_generation.csv, by_policy.csv, divergences.csv, results.json, table.md in out_dir
(default: report/ next to this file).

Counting. One operation is one decision: the kernel verdict of one call, compared with the verdict of the independent oracle (e2model.decide).
`match` means the same verdict; `undue_allow` the kernel allowed what the oracle denies; `wrongful_deny` the kernel denied what the oracle allows.
Operations are grouped by policy (50 per policy, applied together as one generation of one Pod), and policies are grouped by Pod: the policy is the
unit of the second interval, because the operations of one policy share its rule tables. The intervals are exact (Clopper-Pearson, 95 %) and
describe these decisions and policies only; they say nothing about other policies, other agent builds or other hooks."""
import csv,json,math,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
Y=HERE.parent
C=Y.parents[2]
N=C/'protocol'/Y.name
ANALYSIS=Y/'analysis'
MAX_ATTEMPTS=2
CLASSES=('exec','read','write','connect')
RULES=('allow-entry','deny-entry','default')
STATUSES=('match','undue_allow','wrongful_deny','inconclusive')

def j(path):return json.loads(Path(path).read_text())
def name(row,attempt):return row['slot'] if attempt==1 else '%s-r%d'%(row['slot'],attempt)

def binom_cdf(k,n,p):
    """P(X<=k), X~Binomial(n,p), summed in log space."""
    if k<0:return 0.0
    if k>=n:return 1.0
    if p<=0:return 1.0
    if p>=1:return 0.0
    total=0.0
    for i in range(k+1):
        total+=math.exp(math.lgamma(n+1)-math.lgamma(i+1)-math.lgamma(n-i+1)+i*math.log(p)+(n-i)*math.log1p(-p))
    return min(1.0,total)
def cp_interval(k,n,conf=0.95):
    """Exact two-sided Clopper-Pearson interval for k events in n trials."""
    if n==0:return (None,None)
    a=(1-conf)/2
    def solve(f,lo=0.0,hi=1.0):
        for _ in range(100):
            mid=(lo+hi)/2
            if f(mid):hi=mid
            else:lo=mid
        return (lo+hi)/2
    lower=0.0 if k==0 else solve(lambda p:1-binom_cdf(k-1,n,p)>=a)
    upper=1.0 if k==n else solve(lambda p:binom_cdf(k,n,p)<=a)
    return (lower,upper)

def load():
    roster=list(csv.DictReader((N/'slots.csv').open()))
    tries=[];positions=[]
    for row in roster:
        mine=[]
        for attempt in range(1,MAX_ATTEMPTS+1):
            n=name(row,attempt)
            cf=ANALYSIS/n/'classification.json'
            if not cf.is_file():break
            c=j(cf)
            rec=dict(slot=n,position=row['slot'],block=int(row['block']),attempt=attempt,first_policy=int(row['first_policy']),count=int(row['count']),
                     cls=c['class'],reason=c['reason'],error=(c.get('error') or '')[:160],generations=0,operations=0,counts=dict.fromkeys(STATUSES,0),ops=[])
            rf=ANALYSIS/n/'result.json'
            if c['class']=='evaluable' and rf.is_file():
                r=j(rf)
                rec.update(generations=r['generations'],operations=r['operations'],counts=r['counts'])
                with (ANALYSIS/n/'operations.csv').open() as fh:rec['ops']=list(csv.DictReader(fh))
                rec['evidence']=r.get('evidence',[])
            mine.append(rec);tries.append(rec)
            if rec['cls']=='evaluable':break
        positions.append(dict(row=row,tries=mine,final=mine[-1] if mine else None))
    return roster,tries,positions

def rate(k,n):return None if n==0 else k/n
def fmt(x,d=4):return '' if x is None else ('%.*f'%(d,x))
def tally(rows):
    out=dict.fromkeys(STATUSES,0);out['operations']=0;out['expected_allow']=0;out['expected_deny']=0
    for r in rows:
        out['operations']+=1;out[r['status']]+=1
        out['expected_'+r['expected']]+=1
    return out

def build():
    roster,tries,positions=load()
    final=[p['final'] for p in positions if p['final'] and p['final']['cls']=='evaluable']
    ops=[]
    for rec in final:
        for o in rec['ops']:
            ops.append(dict(slot=rec['slot'],position=rec['position'],block=rec['block'],generation=int(o['generation']),policy=int(o['policy']),i=int(o['i']),cls=o['cls'],
                            target=o['target'],expected=o['expected'],rule=o['rule'],observed=o['observed'],status=o['status'],errno=o['errno'],witness=o['witness'],note=o['note']))
    ops.sort(key=lambda o:(o['block'],o['position'],o['generation'],o['i']))
    total=tally(ops)
    by_class={c:tally([o for o in ops if o['cls']==c]) for c in CLASSES}
    by_rule={r:{c:tally([o for o in ops if o['rule']==r and o['cls']==c]) for c in CLASSES} for r in RULES}
    by_generation={g:tally([o for o in ops if o['generation']==g]) for g in sorted({o['generation'] for o in ops})}
    by_policy={}
    for o in ops:by_policy.setdefault(o['policy'],[]).append(o)
    policies=[dict(policy=k,slot=v[0]['slot'],generation=v[0]['generation'],**tally(v)) for k,v in sorted(by_policy.items())]
    diverging=[p for p in policies if p['undue_allow'] or p['wrongful_deny']]
    inconclusive=[p for p in policies if p['inconclusive']]
    divergences=[o for o in ops if o['status'] in ('undue_allow','wrongful_deny')]
    planned=len(positions);tried=sum(1 for p in positions if p['tries']);ev=len(final)
    counts=dict(positions=planned,started=tried,evaluable=ev,tries=len(tries),
                non_evaluable=sum(1 for p in positions if p['final'] and p['final']['cls']=='non_evaluable'),
                suspended=sum(1 for p in positions if p['final'] and p['final']['cls']=='suspended'),
                anomaly=sum(1 for p in positions if p['final'] and p['final']['cls']=='anomaly'),
                unresolved=planned-tried,
                retries=sum(1 for t in tries if t['attempt']>1),
                policies_evaluated=len(policies),policies_planned=sum(int(r['count']) for r in roster),operations=len(ops),operations_planned=50*sum(int(r['count']) for r in roster))
    diverge=total['undue_allow']+total['wrongful_deny']
    ci=dict(decisions=dict(n=total['operations'],divergent=diverge,inconclusive=total['inconclusive'],interval=cp_interval(diverge,total['operations'])),
            policies=dict(n=len(policies),divergent=len(diverging),interval=cp_interval(len(diverging),len(policies))))
    return dict(roster=roster,tries=tries,positions=positions,ops=ops,total=total,by_class=by_class,by_rule=by_rule,by_generation=by_generation,policies=policies,
                diverging=diverging,inconclusive_policies=inconclusive,divergences=divergences,counts=counts,ci=ci)

def write_csv(path,fields,rows):
    with Path(path).open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=fields,lineterminator='\n',extrasaction='ignore');w.writeheader();w.writerows(rows)

def table(a):
    t=a['total'];c=a['counts'];ci=a['ci']
    def pc(x):return 'n/a' if x is None else '%.2f %%'%(100*x)
    lines=['# E2 — mixed permissions: descriptive results','',
           '%d of %d positions evaluable (%d tries, %d retries); %d of %d policies and %d of %d decisions evaluated.'%(c['evaluable'],c['positions'],c['tries'],c['retries'],c['policies_evaluated'],c['policies_planned'],c['operations'],c['operations_planned']),
           '',
           'Counts are decisions (one operation each). `match` = kernel verdict equals the oracle verdict; the interval is the exact 95 %% Clopper-Pearson interval of the divergence rate of these %d decisions, not a statement about other policies.'%t['operations'],'',
           '| class | decisions | expected allow | expected deny | match | undue allow | wrongful deny | inconclusive |','|---|---:|---:|---:|---:|---:|---:|---:|']
    for k,v in list(a['by_class'].items())+[('all',t)]:
        lines.append('| %s | %d | %d | %d | %d | %d | %d | %d |'%(k,v['operations'],v['expected_allow'],v['expected_deny'],v['match'],v['undue_allow'],v['wrongful_deny'],v['inconclusive']))
    lines+=['','Retained rule (oracle):','','| rule | decisions | match | undue allow | wrongful deny | inconclusive |','|---|---:|---:|---:|---:|---:|']
    for r in RULES:
        v=tally([o for o in a['ops'] if o['rule']==r])
        lines.append('| %s | %d | %d | %d | %d | %d |'%(r,v['operations'],v['match'],v['undue_allow'],v['wrongful_deny'],v['inconclusive']))
    lo,hi=ci['decisions']['interval']
    plo,phi=ci['policies']['interval']
    lines+=['','Divergent decisions: %d of %d (%s; exact 95 %% interval %s to %s).'%(ci['decisions']['divergent'],ci['decisions']['n'],pc(rate(ci['decisions']['divergent'],ci['decisions']['n'])),pc(lo),pc(hi)),
            'Policies with at least one divergent decision: %d of %d (exact 95 %% interval %s to %s). Policies with an inconclusive operation: %d.'%(ci['policies']['divergent'],ci['policies']['n'],pc(plo),pc(phi),len(a['inconclusive_policies'])),'']
    if a['divergences']:
        lines+=['Divergences (every one is listed in divergences.csv):','','| slot | generation | policy | class | target | expected | observed | rule | errno |','|---|---:|---:|---|---|---|---|---|---:|']
        for d in a['divergences']:
            lines.append('| %s | %d | %d | %s | %s | %s | %s | %s | %s |'%(d['slot'],d['generation'],d['policy'],d['cls'],d['target'],d['expected'],d['observed'],d['rule'],d['errno']))
    else:lines.append('No divergence between the oracle and the kernel on the evaluated decisions.')
    lines+=['','Positions not evaluable: %d; suspended: %d; anomalies: %d; positions never started: %d.'%(c['non_evaluable'],c['suspended'],c['anomaly'],c['unresolved']),'']
    return '\n'.join(lines)

def main(out):
    a=build()
    out=Path(out);out.mkdir(parents=True,exist_ok=True)
    write_csv(out/'operations.csv',['slot','position','block','generation','policy','i','cls','target','expected','rule','observed','status','errno','witness','note'],a['ops'])
    write_csv(out/'slots.csv',['slot','position','block','attempt','first_policy','count','cls','reason','generations','operations','error'],a['tries'])
    write_csv(out/'by_class.csv',['cls']+['operations','expected_allow','expected_deny']+list(STATUSES),[dict(cls=k,**v) for k,v in a['by_class'].items()])
    write_csv(out/'by_rule.csv',['rule','cls','operations','expected_allow','expected_deny']+list(STATUSES),[dict(rule=r,cls=c,**v) for r,m in a['by_rule'].items() for c,v in m.items()])
    write_csv(out/'by_generation.csv',['generation','operations','expected_allow','expected_deny']+list(STATUSES),[dict(generation=g,**v) for g,v in a['by_generation'].items()])
    write_csv(out/'by_policy.csv',['policy','slot','generation','operations','expected_allow','expected_deny']+list(STATUSES),a['policies'])
    write_csv(out/'divergences.csv',['slot','position','block','generation','policy','i','cls','target','expected','rule','observed','status','errno','witness','note'],a['divergences'])
    res=dict(descriptive_only=True,counts=a['counts'],total=a['total'],by_class=a['by_class'],by_rule=a['by_rule'],intervals=a['ci'],
             divergent_policies=[p['policy'] for p in a['diverging']],inconclusive_policies=[p['policy'] for p in a['inconclusive_policies']],
             positions=[dict(position=p['row']['slot'],block=int(p['row']['block']),tries=[(t['slot'],t['cls'],t['reason']) for t in p['tries']]) for p in a['positions']])
    (out/'results.json').write_text(json.dumps(res,indent=1,sort_keys=True)+'\n')
    (out/'table.md').write_text(table(a))
    print(table(a))
if __name__=='__main__':main(sys.argv[1] if len(sys.argv)>1 else HERE)
