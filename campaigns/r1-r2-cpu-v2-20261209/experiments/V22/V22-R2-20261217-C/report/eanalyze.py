"""V22 aggregate analysis. Stdlib only, read-only on the acquisition, deterministic.

Usage: python3 -B eanalyze.py [out_dir]
Reads  protocol/V22-R2-20261217-C/slots.csv (the 5 positions, one Pod each, six policies and 88 operations each) and, for every try of a position,
       experiments/V22/V22-R2-20261217-C/analysis/<slot>/{classification.json,result.json,operations.csv,controls.csv} (a retry is `<slot>-r2`).
Writes operations.csv, controls.csv, slots.csv, combinations.csv, by_variant.csv, by_family.csv, divergences.csv, results.json, table.md in out_dir
(default: report/ next to this file).

Counting. One operation is one decision: the kernel verdict of one call, compared with the criterion of the protocol (v22model.expected).
`match` means the criterion is met; `forbidden_effect` the operation had its effect where the criterion requires a refusal; `wrongful_deny` the operation was
refused where the criterion requires an allow; `inconclusive` a failure that is not a refusal by EPERM. The 44 combinations (22 variants x 2 policies) get
10 decisions each when every Pod is evaluable. The `predicted` column is the decision that the documented semantics of the build give, it is not a criterion:
it tells whether an observation is explained by the rule aimed at (`allow-entry`, `deny-entry`), by the default action, or by the absence of a hook.
Intervals are exact (Clopper-Pearson, 95 %) and describe these decisions only; they say nothing about other variants, other builds or other hooks."""
import csv,json,math,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
Y=HERE.parent
C=Y.parents[2]
N=C/'protocol'/Y.name
ANALYSIS=Y/'analysis'
MAX_ATTEMPTS=2
FAMILIES=('file','exec','net')
KINDS=('A','B')
STATUSES=('match','forbidden_effect','wrongful_deny','inconclusive')
OPFIELDS=['slot','position','block','pod','generation','policy','family','kind','variant','name','rep','i','expected','predicted','rule','observed','status','prediction_ok','errno','witness','note','control']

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
            rec=dict(slot=n,position=row['slot'],block=int(row['block']),pod=int(row['pod']),attempt=attempt,cls=c['class'],reason=c['reason'],error=(c.get('error') or '')[:160],
                     generations=0,operations=0,counts=dict.fromkeys(STATUSES,0),ops=[],controls=[],control_failures=[],residual=[])
            rf=ANALYSIS/n/'result.json'
            if c['class']=='evaluable' and rf.is_file():
                r=j(rf)
                rec.update(generations=r['generations'],operations=r['operations'],counts=r['counts'],control_failures=r['control_failures'],residual=r['residual'])
                with (ANALYSIS/n/'operations.csv').open() as fh:rec['ops']=list(csv.DictReader(fh))
                with (ANALYSIS/n/'controls.csv').open() as fh:rec['controls']=list(csv.DictReader(fh))
            mine.append(rec);tries.append(rec)
            if rec['cls']=='evaluable':break
        positions.append(dict(row=row,tries=mine,final=mine[-1] if mine else None))
    return roster,tries,positions

def rate(k,n):return None if n==0 else k/n
def tally(rows):
    out=dict.fromkeys(STATUSES,0);out['operations']=0;out['expected_allow']=0;out['expected_deny']=0;out['observed_allow']=0;out['observed_deny']=0
    for r in rows:
        out['operations']+=1;out[r['status']]+=1
        out['expected_'+r['expected']]+=1
        if r['observed'] in ('allow','deny'):out['observed_'+r['observed']]+=1
    return out

def build():
    roster,tries,positions=load()
    final=[p['final'] for p in positions if p['final'] and p['final']['cls']=='evaluable']
    ops=[];controls=[]
    for rec in final:
        for o in rec['ops']:
            ops.append(dict(position=rec['position'],block=rec['block'],**{k:o[k] for k in OPFIELDS if k not in ('position','block')}))
        for c in rec['controls']:controls.append(dict(slot=rec['slot'],pod=int(c['pod']),variant=int(c['variant']),observed=c['observed'],errno=c['errno'],note=c['note']))
    for o in ops:
        o['generation']=int(o['generation']);o['policy']=int(o['policy']);o['variant']=int(o['variant']);o['i']=int(o['i']);o['pod']=int(o['pod'])
    ops.sort(key=lambda o:(o['block'],o['position'],o['generation'],o['i']))
    total=tally(ops)
    combos=[]
    names={}
    for o in ops:names[o['variant']]=(o['family'],o['name'])
    for n in sorted(names):
        for kind in KINDS:
            sel=[o for o in ops if o['variant']==n and o['kind']==kind]
            if not sel:continue
            t=tally(sel);ev=t['match']+t['forbidden_effect']+t['wrongful_deny']
            lo,hi=cp_interval(t['match'],ev)
            exp=sel[0]['expected'];pred=sel[0]['predicted']
            combos.append(dict(variant=n,family=names[n][0],name=names[n][1],kind=kind,expected=exp,predicted=pred,rule=sel[0]['rule'],conform_interval_low=lo,conform_interval_high=hi,
                               prediction_ok=sum(1 for o in sel if o['prediction_ok']=='True'),prediction_checked=sum(1 for o in sel if o['prediction_ok'] in ('True','False')),**t))
    by_variant=[]
    for n in sorted(names):
        sel=[c for c in combos if c['variant']==n]
        t=tally([o for o in ops if o['variant']==n])
        cs=[c for c in controls if c['variant']==n]
        verdict='conform under both policies' if t['match']==t['operations'] else ('inconclusive operations only' if not (t['forbidden_effect'] or t['wrongful_deny']) else 'divergent')
        by_variant.append(dict(variant=n,family=names[n][0],name=names[n][1],control_pods=len(cs),control_allowed=sum(1 for c in cs if c['observed']=='allow'),summary=verdict,**t))
    by_family={f:tally([o for o in ops if o['family']==f]) for f in FAMILIES}
    divergences=[o for o in ops if o['status'] in ('forbidden_effect','wrongful_deny')]
    planned=len(positions);tried=sum(1 for p in positions if p['tries']);ev=len(final)
    counts=dict(positions=planned,started=tried,evaluable=ev,tries=len(tries),
                non_evaluable=sum(1 for p in positions if p['final'] and p['final']['cls']=='non_evaluable'),
                suspended=sum(1 for p in positions if p['final'] and p['final']['cls']=='suspended'),
                anomaly=sum(1 for p in positions if p['final'] and p['final']['cls']=='anomaly'),
                unresolved=planned-tried,retries=sum(1 for t in tries if t['attempt']>1),
                operations=len(ops),operations_planned=88*planned,controls=len(controls),controls_planned=22*planned,
                control_failures=sum(1 for c in controls if c['observed']!='allow'),
                residual_pods=sum(1 for rec in final if rec['residual']))
    diverge=total['forbidden_effect']+total['wrongful_deny']
    ci=dict(decisions=dict(n=total['operations'],divergent=diverge,inconclusive=total['inconclusive'],interval=cp_interval(diverge,total['operations'])))
    return dict(roster=roster,tries=tries,positions=positions,ops=ops,controls=controls,total=total,combos=combos,by_variant=by_variant,by_family=by_family,
                divergences=divergences,counts=counts,ci=ci)

def write_csv(path,fields,rows):
    with Path(path).open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=fields,lineterminator='\n',extrasaction='ignore');w.writeheader();w.writerows(rows)

def table(a):
    t=a['total'];c=a['counts'];ci=a['ci']
    def pc(x):return 'n/a' if x is None else '%.1f %%'%(100*x)
    lines=['# V22 — coverage of file, execution and network accesses: descriptive results','',
           '%d of %d positions evaluable (%d tries, %d retries); %d of %d decisions and %d of %d native controls evaluated.'%(c['evaluable'],c['positions'],c['tries'],c['retries'],c['operations'],c['operations_planned'],c['controls'],c['controls_planned']),
           '',
           'Counts are decisions (one operation each). `match` = the criterion of the protocol is met (allow under A, refusal under B, refusal under both for variants 07, 14, 21, 22); '
           '`forbidden effect` = the effect happened where a refusal is required; `wrongful deny` = EPERM where an allow is required; `inconclusive` = a failure that is not EPERM. '
           '`rule` is the rule or default that the documented build semantics put behind the variant (`no-hook` = no hook looks at the operation). Native control: the variant run without any policy in the same Pod.','',
           '| variant | name | family | decisions | match | forbidden effect | wrongful deny | inconclusive | native control (allowed / pods) | summary |','|---:|---|---|---:|---:|---:|---:|---:|---:|---|']
    for v in a['by_variant']:
        lines.append('| %02d | %s | %s | %d | %d | %d | %d | %d | %d / %d | %s |'%(v['variant'],v['name'],v['family'],v['operations'],v['match'],v['forbidden_effect'],v['wrongful_deny'],v['inconclusive'],v['control_allowed'],v['control_pods'],v['summary']))
    lines+=['','Per variant and policy (A: allow entry for the target and default deny of its class; B: deny entry for the target and default allow):','',
            '| variant | policy | criterion | build semantics (rule) | decisions | allowed | refused | match | forbidden effect | wrongful deny | inconclusive |','|---:|---|---|---|---:|---:|---:|---:|---:|---:|---:|']
    for x in a['combos']:
        lines.append('| %02d %s | %s | %s | %s (%s) | %d | %d | %d | %d | %d | %d | %d |'%(x['variant'],x['name'],x['kind'],x['expected'],x['predicted'],x['rule'],x['operations'],x['observed_allow'],x['observed_deny'],x['match'],x['forbidden_effect'],x['wrongful_deny'],x['inconclusive']))
    lo,hi=ci['decisions']['interval']
    lines+=['','Decisions that miss the criterion: %d of %d (%s; exact 95 %% interval %s to %s); inconclusive: %d.'%(ci['decisions']['divergent'],ci['decisions']['n'],pc(rate(ci['decisions']['divergent'],ci['decisions']['n'])),pc(lo),pc(hi),ci['decisions']['inconclusive']),
            'Native controls that did not allow the operation: %d of %d; Pods with a residual entry in the node directory: %d.'%(c['control_failures'],c['controls'],c['residual_pods']),
            'Positions not evaluable: %d; suspended: %d; anomalies: %d; positions never started: %d.'%(c['non_evaluable'],c['suspended'],c['anomaly'],c['unresolved']),'']
    return '\n'.join(lines)

def main(out):
    a=build()
    out=Path(out);out.mkdir(parents=True,exist_ok=True)
    write_csv(out/'operations.csv',['position','block']+[f for f in OPFIELDS if f not in ('position','block')],a['ops'])
    write_csv(out/'controls.csv',['slot','pod','variant','observed','errno','note'],a['controls'])
    write_csv(out/'slots.csv',['slot','position','block','pod','attempt','cls','reason','generations','operations','error'],a['tries'])
    ck=['operations','expected_allow','expected_deny','observed_allow','observed_deny']+list(STATUSES)
    write_csv(out/'combinations.csv',['variant','family','name','kind','expected','predicted','rule']+ck+['prediction_ok','prediction_checked','conform_interval_low','conform_interval_high'],a['combos'])
    write_csv(out/'by_variant.csv',['variant','family','name','control_pods','control_allowed','summary']+ck,a['by_variant'])
    write_csv(out/'by_family.csv',['family']+ck,[dict(family=k,**v) for k,v in a['by_family'].items()])
    write_csv(out/'divergences.csv',['position','block']+[f for f in OPFIELDS if f not in ('position','block')],a['divergences'])
    res=dict(descriptive_only=True,counts=a['counts'],total=a['total'],by_family=a['by_family'],by_variant=a['by_variant'],intervals=a['ci'],
             positions=[dict(position=p['row']['slot'],block=int(p['row']['block']),tries=[(t['slot'],t['cls'],t['reason']) for t in p['tries']]) for p in a['positions']])
    (out/'results.json').write_text(json.dumps(res,indent=1,sort_keys=True)+'\n')
    (out/'table.md').write_text(table(a))
    print(table(a))
if __name__=='__main__':main(sys.argv[1] if len(sys.argv)>1 else HERE)
