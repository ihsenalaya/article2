"""Independent review of the R series: every slot is derived again from its raw archive, without any code of the acquisition, the audit or
the classification (standard library only).

Usage: python3 -B check.py [--complete] [--blocks N] [out_dir]
Reads  protocol/R00-R2-20261217-A/slots.csv (the positions of the first N blocks, default 4: amendment 1 reduced the series from 240 slots in 20 blocks to
       R-001..R-048; data of a later block, if any, is listed as out of scope and is neither counted nor a problem), experiments/R/R00-R2-20261217-A/{ledger.jsonl,records/<slot>/,analysis/<slot>/} and, if present,
       experiments/R/R00-R2-20261217-A/report/{slots.csv,results.json} (the series' own analysis), which it then compares with.
Writes out_dir/{slots.csv,summary.json,SHA256SUMS} (default: results/ next to this file). Exit status 0 only if no problem was found
(and, with --complete, if every position of the retained blocks ends evaluable).

What is derived for every try: the integrity of the sealed archive and its ledger events; the 241 grid attempts joined with the external receiver;
the request interval; the bracket of every worker instant on the pilot clock from the four-timestamp exchanges (a bracket wider than 50 ms
is a problem for an instant that enters a reported delay); the first denied attempt, the last success, the agent's observation and revocation
stages; the first revoked signed report (publication and external verification). Delays are intervals [lower, upper] in ms from the request:
lower = low edge - request end, upper = high edge - request begin."""
import bisect,csv,hashlib,json,os,re,statistics,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
C=HERE.parents[2]
ID='R00-R2-20261217-A'
X=C/'experiments'/'R'/ID
N=C/'protocol'/ID
SAMPLES=241;REVOKE_INDEX=120;MIN_PRE=100;BETWEEN=50_000_000;MAX_ATTEMPTS=2;BLOCKS=4
ARMS=('baseline','revision')
CONDITIONS=('poll-500','poll-1000','poll-2000','poll-5000','poll-10000','watch-10000')

def sha(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def jget(p):return json.loads(Path(p).read_text())
def rows(p):
    p=Path(p)
    return [json.loads(x) for x in p.read_bytes().splitlines() if x.strip()] if p.exists() else []
def kv(line):return dict(re.findall(r'(\w+)=(\S+)',line))
def ms(a,b):return round(a/1e6,3),round(b/1e6,3)

def integrity(d):
    problems=[]
    f=d/'SHA256SUMS'
    if not f.is_file():return ['no SHA256SUMS']
    listed={}
    for line in f.read_text().splitlines():
        h,name=line.split(None,1);listed[name.strip().lstrip('*')]=h
    present={p.name for p in d.iterdir() if p.is_file() and p.name!='SHA256SUMS'}
    if set(listed)!=present:problems.append('SHA256SUMS lists %d files, %d present'%(len(listed),len(present)))
    for name,h in listed.items():
        if (d/name).is_file() and sha(d/name)!=h:problems.append('checksum '+name)
    return problems

def make_bound(d):
    obs=[]
    for r in rows(d/'anchors.jsonl'):
        if r.get('status')!='observed':continue
        t1,t2,t3,t4=(r[k]['monotonic_ns'] for k in ('t1','t2','t3','t4'))
        if t1<=t4 and t2<=t3:
            for k in (t2,t3):obs.append((k,(t1,t4)))
    obs.sort(key=lambda z:z[0])
    ts=[a for a,_ in obs]
    def bound(ns):
        """Smallest pilot interval that holds the worker instant: from the last exchange before it to the first one after it."""
        i=bisect.bisect_left(ts,ns-1000)-1;j=bisect.bisect_right(ts,ns+1000)
        if not 0<=i<j<len(ts):return None
        return obs[i][1][0],obs[j][1][1]
    return bound,len(obs)

def derive(d):
    """All results of one archive. `problems` lists what makes the slot non evaluable according to the protocol; nothing else raises."""
    d=Path(d)
    out=dict(problems=[],delays={},counts={})
    P=out['problems']
    slot=jget(d/'slot.json')
    out['version']=slot['version'];out['condition']=slot['condition']
    if (d/'failure.json').is_file():P.append('failure.json: '+jget(d/'failure.json')['error'][:80]);return out
    grid=rows(d/'grid.jsonl')
    attempts=sorted((r for r in grid if r.get('kind')=='attempt' and 'i' in r),key=lambda r:r['i'])
    if [r['i'] for r in attempts]!=list(range(SAMPLES)) or sum(1 for r in grid if r.get('kind')=='end')!=1:P.append('grid incomplete');return out
    prefix='rgr-'+slot['trial'][:12]+'-'
    receipts=[r['marker'] for r in rows(d/'receiver.jsonl') if r.get('marker','').startswith(prefix)]
    if len(receipts)!=len(set(receipts)):P.append('duplicate receipts')
    seen=set(receipts)
    for r in attempts:
        if r['marker']!=prefix+'%03d'%r['i'] or r['ok']!=(r['marker'] in seen):P.append('witness mismatch at %d'%r['i']);break
        if not r['ok'] and r['errno'] not in (1,110,111,113,0):P.append('witness mismatch: errno %s'%r['errno']);break
    rev=jget(d/'revoke.json')
    if rev['rc']!=0:P.append('request failed');return out
    begin,end=rev['request_begin'],rev['request_end']
    out['request_ms']=[round((end-begin)/1e6,3)]
    bound,n=make_bound(d)
    if n<100:P.append('missing time anchors');return out
    for r in attempts:
        lo=bound(r['start']);hi=bound(r['end'])
        if not lo or not hi:P.append('no clock bracket for attempt %d'%r['i']);return out
        r['lo'],r['hi']=lo[0],hi[1]
    pre=[r for r in attempts if r['hi']<begin]
    post=[r for r in attempts if r['lo']>end]
    out['counts']=dict(pre=len(pre),post=len(post),straddling=SAMPLES-len(pre)-len(post))
    if len(pre)<MIN_PRE or not all(r['ok'] for r in pre):P.append('baseline not allowed')
    denied=[r for r in post if not r['ok'] and r['errno']==1]
    out['counts'].update(post_allowed=sum(1 for r in post if r['ok']),post_denied=len(denied),post_other=sum(1 for r in post if not r['ok'] and r['errno']!=1))
    first=denied[0] if denied else None
    out['outcome']='denied' if first else 'no_denial'
    if first and any(r['ok'] for r in post if r['i']>first['i']):out['anomaly']='allowed attempt after a denied attempt'
    if not first:return out
    last=max((r for r in attempts if r['ok'] and r['i']<first['i']),key=lambda r:r['i'])
    def strict(ns,what):
        lo,hi=bound(ns)
        if hi-lo>BETWEEN:P.append('inter-machine budget: '+what)
        return lo,hi
    for label,r in (('first_denied',first),('last_success',last)):
        lo=strict(r['start'],label)[0];hi=strict(r['end'],label)[1]
        out['delays'][label]=ms(lo-end,hi-begin)
    out['first_denied_index']=first['i'];out['last_success_index']=last['i']
    # agent stages
    name=slot['name'];key='run-'+name+'/'+name
    ids={str(i) for i in jget(d/'P-before.json')['status']['appliedCgroupIDs']}
    obs=[];leaf=[];keys=[]
    for line in (d/'agent.log').read_text().splitlines():
        if line.startswith('R key '):
            f=kv(line)
            if f.get('leaf') in ids and f.get('to_ns','').isdigit():keys.append(f)
        elif ' msg="R observation"' in line or ' msg="R leaf"' in line:
            f=kv(line)
            if f.get('policy')!=key:continue
            if ' msg="R observation"' in line:
                if f.get('observed_ns','').isdigit():obs.append(f)
            elif f.get('clean_ns','').isdigit():leaf.append(f)
    if not obs:P.append('stage record missing: R observation')
    else:
        first_seen=min(obs,key=lambda f:int(f['observed_ns']))
        lo,hi=strict(int(first_seen['observed_ns']),'observed');out['delays']['observed']=ms(lo-end,hi-begin);out['via']=first_seen.get('via')
    if not leaf and not keys:P.append('stage record missing: R leaf or R key')
    if leaf:
        lo,hi=strict(max(int(f['clean_ns']) for f in leaf),'revoke_end');out['delays']['revoke_end']=ms(lo-end,hi-begin)
    if keys:
        lo,hi=strict(max(int(f['to_ns']) for f in keys),'map_end');out['delays']['map_end']=ms(lo-end,hi-begin)
    # first revoked signed report
    best=None
    for r in rows(d/'evidence.jsonl'):
        o=r.get('object') or {};s=o.get('status') or {}
        if r.get('type') in ('ADDED','MODIFIED') and (s.get('signature') or {}).get('signature') and s.get('authorizationState')=='revoked' and s.get('revokedAt'):
            if best is None or s['evidenceSequence']<best[0]:best=(s['evidenceSequence'],o['metadata']['resourceVersion'])
    if best:
        out['evidence_seq']=best[0]
        for line in (d/'agent.log').read_text().splitlines():
            if ' msg="R publication"' in line:
                f=kv(line)
                if f.get('seq')==str(best[0]) and f.get('ok')=='true' and f.get('ack_ns','').isdigit():
                    b=bound(int(f['ack_ns']))
                    if b:out['delays']['evidence_published']=ms(b[0]-end,b[1]-begin)
                    break
        for v in rows(d/'verdicts.jsonl'):
            if v.get('label')=='later' and v.get('rv')==best[1] and 'verdict' in v:
                out['delays']['evidence_verified']=ms(v['begin_mono']-end,v['end_mono']-begin)
                out['evidence_valid']=v['verdict']['valid'];out['evidence_authorized_and_compliant']=v['verdict']['authorized_and_compliant'];break
    return out

def close(a,b,tol=0.0015):
    return a is not None and b is not None and abs(a[0]-b[0])<=tol and abs(a[1]-b[1])<=tol

def slot_name(row,attempt):return row['slot'] if attempt==1 else '%s-r%d'%(row['slot'],attempt)

def compare_audit(slot,derived,audit):
    """The series' audit result against the independent derivation, key by key."""
    bad=[]
    if audit['outcome']!=derived['outcome']:bad.append('outcome %s / %s'%(audit['outcome'],derived['outcome']))
    for k,a in (('post_allowed','post_allowed'),('post_denied','post_denied')):
        if audit[a]!=derived['counts'][k]:bad.append('%s %s / %s'%(k,audit[a],derived['counts'][k]))
    if audit['straddling_attempts']!=derived['counts']['straddling']:bad.append('straddling')
    mapping=dict(observed='observed',first_denied='first_denied',last_success='last_success',revoke_end='revoke_end' if derived['version']=='revision' else 'map_end')
    for k,dk in mapping.items():
        a=audit['delays_ms'].get(dk);b=derived['delays'].get(dk)
        if a is None and b is None:continue
        if not close(a,b):bad.append('%s %s / %s'%(k,a,b))
    return bad

def main(argv):
    global BLOCKS
    complete='--complete' in argv
    if '--blocks' in argv:
        BLOCKS=int(argv[argv.index('--blocks')+1]);argv=argv[:argv.index('--blocks')]+argv[argv.index('--blocks')+2:]
    args=[a for a in argv if not a.startswith('--')]
    out=Path(args[0]) if args else HERE/'results'
    out.mkdir(parents=True,exist_ok=True)
    with (N/'slots.csv').open() as f:full=list(csv.DictReader(f))
    roster=[r for r in full if int(r['block'])<=BLOCKS]
    later={r['slot'] for r in full if int(r['block'])>BLOCKS}
    def beyond(name):return name.split('-r')[0] in later
    ledger=rows(X/'ledger.jsonl')
    by_slot={}
    for e in ledger:
        if e['event']!='hold' and not beyond(e['slot']):by_slot.setdefault(e['slot'],[]).append(e)
    out_of_scope=sorted({e['slot'] for e in ledger if e['event']!='hold' and beyond(e['slot'])}|
                        ({p.name for p in (X/'records').iterdir() if p.is_dir() and beyond(p.name)} if (X/'records').is_dir() else set()))
    problems=[];recs=[];positions=[];in_flight=[]
    last_slot=next((e['slot'] for e in reversed(ledger) if e['event']!='hold' and not beyond(e['slot'])),None)   # only the slot written last can still be in flight
    names=set()
    for row in roster:
        mine=[]
        for attempt in range(1,MAX_ATTEMPTS+1):
            n=slot_name(row,attempt)
            d=X/'records'/n
            if not d.is_dir():break
            names.add(n)
            rec=dict(slot=n,position=row['slot'],block=int(row['block']),attempt=attempt,version=row['version'],condition=row['condition'])
            pr=[]
            ev0=sorted(e['event'] for e in by_slot.get(n,[]))
            if n==last_slot and (ev0==['reserved'] or ev0==['reserved','sealed']):
                # the slot being written (reserved, possibly sealed, not yet classified): not derived, not a problem unless the series is declared complete
                in_flight.append(n)
                if complete:problems.append(n+': slot still in flight')
                break
            pr+=integrity(d)
            ev=sorted(e['event'] for e in by_slot.get(n,[]))
            if ev!=['classified','reserved','sealed']:pr.append('ledger events '+','.join(ev))
            else:
                if next(e for e in by_slot[n] if e['event']=='sealed')['digest']!=sha(d/'SHA256SUMS'):pr.append('sealed digest')
            cf=X/'analysis'/n/'classification.json'
            if not cf.is_file():pr.append('no classification')
            else:
                c=jget(cf);rec['audit_class']=c['class'];rec['audit_reason']=c['reason']
                if ev==['classified','reserved','sealed'] and next(e for e in by_slot[n] if e['event']=='classified')['summary']!=sha(cf):pr.append('classification changed')
            try:
                dv=derive(d)
            except Exception as exc:
                dv=dict(problems=['derivation error: %s: %s'%(type(exc).__name__,str(exc)[:80])],delays={},counts={})
            rec['derived']=dv
            rec['derived_class']='evaluable' if not dv['problems'] and not dv.get('anomaly') else ('anomaly' if dv.get('anomaly') else 'not_evaluable')
            if 'audit_class' in rec:
                if rec['audit_class']=='evaluable':
                    if rec['derived_class']!='evaluable':pr.append('audit evaluable, derivation: '+'; '.join(dv['problems'] or [dv.get('anomaly','')]))
                    else:
                        rf=X/'analysis'/n/'result.json'
                        if not rf.is_file():pr.append('no result.json')
                        else:pr+=compare_audit(n,dv,jget(rf))
                elif rec['audit_class'] in ('non_evaluable','suspended'):
                    if rec['derived_class']=='evaluable':pr.append('audit %s (%s), derivation finds no problem'%(rec['audit_class'],rec['audit_reason']))
                else:pr.append('audit class '+rec['audit_class'])
            rec['problems']=pr
            problems+=['%s: %s'%(n,p) for p in pr]
            mine.append(rec);recs.append(rec)
            if rec.get('audit_class')=='evaluable':break
        # a retry exists only after a try that is not evaluable
        for a,b in zip(mine,mine[1:]):
            if a.get('audit_class')=='evaluable':problems.append(b['slot']+': retry after an evaluable try')
        positions.append(dict(row=row,tries=mine))
    on_disk={p.name for p in (X/'records').iterdir() if p.is_dir() and not beyond(p.name)} if (X/'records').is_dir() else set()
    for extra in sorted(on_disk-names-set(in_flight)):problems.append(extra+': archive of no roster position')
    for n in sorted(set(by_slot)-names-set(in_flight)):problems.append(n+': ledger events without archive')
    finals=[p['tries'][-1] if p['tries'] else None for p in positions]
    evaluable=sum(1 for f in finals if f and f.get('audit_class')=='evaluable' and not f['problems'])
    if complete:
        for p,f in zip(positions,finals):
            if not f:problems.append(p['row']['slot']+': position not started')
            elif f.get('audit_class')!='evaluable':problems.append(f['slot']+': final try is '+str(f.get('audit_class')))
    # independent per-condition table
    table=[]
    for arm in ARMS:
        for cond in CONDITIONS:
            ps=[(p,f) for p,f in zip(positions,finals) if p['row']['version']==arm and p['row']['condition']==cond]
            evs=[f for _,f in ps if f and f.get('audit_class')=='evaluable']
            t=dict(version=arm,condition=cond,planned=len(ps),evaluable=len(evs),tries=sum(len(p['tries']) for p,_ in ps),
                   denied=sum(1 for f in evs if f['derived'].get('outcome')=='denied'),no_denial=sum(1 for f in evs if f['derived'].get('outcome')=='no_denial'))
            for k in ('observed','first_denied','evidence_published'):
                vals=[f['derived']['delays'][k] for f in evs if k in f['derived']['delays']]
                if vals:
                    lo=[v[0] for v in vals];hi=[v[1] for v in vals]
                    t[k]=dict(n=len(vals),lower_median=statistics.median(lo),upper_median=statistics.median(hi),upper_max=max(hi))
            table.append(t)
    # comparison with the series' own analysis
    rep=X/'report'/'slots.csv'
    if rep.is_file():
        with rep.open() as f:
            mine={r['slot']:r for r in csv.DictReader(f)}
        for r in recs:
            m=mine.get(r['slot'])
            if not m:problems.append(r['slot']+': missing from the analysis');continue
            if m['cls']!=(r.get('audit_class') or ''):problems.append(r['slot']+': analysis class '+m['cls'])
            for k in ('observed','first_denied','last_success','evidence_published','evidence_verified'):
                a=(m[k+'_lo'],m[k+'_hi']);b=r['derived']['delays'].get(k)
                if a==('',''):
                    if b is not None and r.get('audit_class')=='evaluable':problems.append('%s: analysis lacks %s'%(r['slot'],k))
                elif b is None or not close((float(a[0]),float(a[1])),b):problems.append('%s: analysis %s %s / %s'%(r['slot'],k,a,b))
        if len(mine)!=len(recs):problems.append('analysis has %d rows, %d tries derived'%(len(mine),len(recs)))
    summary=dict(positions=len(roster),started=sum(1 for f in finals if f),evaluable=evaluable,tries=len(recs),
                 non_evaluable_tries=sum(1 for r in recs if r.get('audit_class')=='non_evaluable'),suspended_tries=sum(1 for r in recs if r.get('audit_class')=='suspended'),
                 conditions=table,problems=problems,complete_mode=complete,in_flight=in_flight,blocks=BLOCKS,out_of_scope=out_of_scope)
    with (out/'slots.csv').open('w',newline='') as f:
        fields=['slot','position','block','attempt','version','condition','audit_class','audit_reason','derived_class','outcome','first_denied_index','last_success_index',
                'observed_lo','observed_hi','first_denied_lo','first_denied_hi','last_success_lo','last_success_hi','revoke_end_lo','revoke_end_hi',
                'evidence_seq','evidence_published_lo','evidence_published_hi','evidence_verified_lo','evidence_verified_hi','problems']
        w=csv.DictWriter(f,fieldnames=fields,lineterminator='\n');w.writeheader()
        for r in recs:
            dv=r['derived'];row=dict(r,outcome=dv.get('outcome',''),first_denied_index=dv.get('first_denied_index',''),last_success_index=dv.get('last_success_index',''),
                                     evidence_seq=dv.get('evidence_seq',''),problems=' | '.join(r['problems'])[:200])
            for k in ('observed','first_denied','last_success','evidence_published','evidence_verified'):
                v=dv['delays'].get(k);row[k+'_lo']=v[0] if v else '';row[k+'_hi']=v[1] if v else ''
            rv=dv['delays'].get('revoke_end') or dv['delays'].get('map_end')
            row['revoke_end_lo']=rv[0] if rv else '';row['revoke_end_hi']=rv[1] if rv else ''
            w.writerow({k:row.get(k,'') for k in fields})
    (out/'summary.json').write_text(json.dumps(summary,indent=2,sort_keys=True)+'\n')
    (out/'SHA256SUMS').write_text(''.join('%s  %s\n'%(sha(out/n),n) for n in ('slots.csv','summary.json')))
    print(json.dumps({k:summary[k] for k in ('positions','started','evaluable','tries','non_evaluable_tries','suspended_tries')},sort_keys=True))
    print('out of scope (later blocks, not counted):',out_of_scope or 'none')
    print('problems:',len(problems))
    for p in problems[:40]:print(' ',p)
    return 1 if problems else 0

if __name__=='__main__':sys.exit(main(sys.argv[1:]))
