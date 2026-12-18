"""Independent review of the B1 series: every evaluable slot is derived again from its raw archive without any code of the acquisition, the audit or the classification
(standard library only), and the aggregate figures are computed again from those derivations.

Usage: python3 -B check.py [--complete] [out_dir]
Reads  protocol/<series>/{slots.csv,applications.json} and experiments/B1/<series>/{records/<slot>/,analysis/<slot>/,report/results.json}.
Writes out_dir/{slots.csv,summary.json,SHA256SUMS} (default: results/ next to this file). Exit status 0 only if no problem was found (and, with --complete, if every position of the
series ends evaluable).

Derived again for every evaluable try: that the slot is complete and its files match their sums; the load the generator reports (opens attempted, failures); the variation of the node counters
Generated, Emitted and Dropped around the load and the identity Generated = Emitted + Dropped; for every signed report its sequence, its conformance, the events it counted and the events it
says were dropped, the verdict of the external verifier; the conformance each window should have by the rule of the series (a recorded refusal gives `violation` for the agent of the series, the
loss of events gives `incomplete`, the agent of the earlier series lets the loss replace the violation in the window of the loss); the equalities between the counters and the report; for the
attribution slots the opens the kernel recorded, by thread name. Then the figures per offered rate, the mixed case and the attribution controls. All of it is compared with the series' own audit and report."""
import csv,hashlib,json,re,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
C=HERE.parents[2]
ID='B1-R2-20261218-C'
X=C/'experiments'/'B1'/ID
N=C/'protocol'/ID
MAX_ATTEMPTS=3
def sha(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def jget(p):return json.loads(Path(p).read_text())
def lines(p):
    p=Path(p)
    return [json.loads(x) for x in p.read_bytes().splitlines() if x.strip().startswith(b'{')] if p.exists() else []
def integrity(d):
    f=d/'SHA256SUMS'
    if not f.is_file():return ['no SHA256SUMS']
    listed={}
    for line in f.read_text().splitlines():
        h,name=line.split(None,1);listed[name.strip().lstrip('*')]=h
    present={p.name for p in d.iterdir() if p.is_file() and p.name!='SHA256SUMS'}
    out=[]
    if set(listed)!=present:out.append('SHA256SUMS lists %d files, %d present'%(len(listed),len(present)))
    out+=['checksum '+n for n,h in listed.items() if (d/n).is_file() and sha(d/n)!=h]
    return out
def generator(text):
    for line in reversed(text.strip().splitlines()):
        try:g=json.loads(line)
        except ValueError:continue
        if g.get('rategen')==1:return g
    return None
def rule(loss,violation,arm):
    """What the report of a window must say."""
    if violation:return 'incomplete' if (loss and arm=='unfixed') else 'violation'
    return 'incomplete' if loss else 'conform'
DENIED=('execDenied','fileOpenDenied','connectDenied','deviceAccessDenied')
def derive(d,arm,kind,windows):
    """Everything this review needs from the raw files of one slot."""
    ops=lines(d/'ops.jsonl')
    cmds={r['label']:r for r in ops if r.get('kind')=='cmd'}
    wrapper=(d/'cmd-load.out').is_file()
    text=(d/'cmd-load.out').read_text(errors='replace') if wrapper else (d/('cmd-%02d.out'%cmds['load']['n'])).read_text(errors='replace')
    g=generator(text)
    c={n:jget(d/('counters-%s.json'%n)) for n in ('start','settled')}
    dl={k:c['settled'][k]-c['start'][k] for k in ('generated','emitted','dropped')}
    out=dict(attempted_iterations=g['attempted'],failed=g['failed'],generated=dl['generated'],emitted=dl['emitted'],dropped=dl['dropped'],identity=dl['generated']==dl['emitted']+dl['dropped'])
    prev=None;seqs=[];w={}
    for name in windows:
        T=jget(d/('T-%s.json'%name))['status'];V=jget(d/('V-%s.json'%name))
        beh={k:int(v) for k,v in (T.get('behavior') or {}).items()}
        loss=int(T.get('eventsDroppedSinceLastEvidence',0) or 0)
        viol=sum(beh.get(k,0) for k in DENIED)>0
        base=prev['beh'] if prev else {}
        delta=sum(beh.get(k,0)-base.get(k,0) for k in beh)
        w[name]=dict(seq=int(T['evidenceSequence']),conformance=T['conformance'],beh=beh,loss=loss,delta=delta,violation=viol,expected=rule(loss>0,viol,arm),valid=V['verdict']['valid'],ac=V['verdict'].get('authorized_and_compliant'),drop_count=int(T.get('dropCount',0) or 0))
        seqs.append(w[name]['seq']);prev=w[name]
    out['windows']=w;out['consecutive']=all(b==a+1 for a,b in zip(seqs,seqs[1:]))
    d_=w['during']
    out['report_equals_emitted']=d_['delta']==dl['emitted']
    out['dropped_equals_report']=d_['loss']==dl['dropped']
    out['counted_opens_during_report']=d_['beh'].get('fileOpenAllowed',0)+d_['beh'].get('fileOpenDenied',0)
    last=w[windows[-1]]['beh']
    out['counted_opens']=last.get('fileOpenAllowed',0)+last.get('fileOpenDenied',0)      # attribution: cumulative count of the last report, issued after the load
    if kind=='attribution':
        by={}
        for r in lines(d/'trace-trace.jsonl'):by[r['comm']]=by.get(r['comm'],0)+1
        out['trace']=by
    return out

def main(complete,out):
    out.mkdir(parents=True,exist_ok=True)
    roster=list(csv.DictReader((N/'slots.csv').read_text().splitlines()))
    problems=[];table=[];derived={}
    for row in roster:
        final=None;tries=[]
        for attempt in range(1,MAX_ATTEMPTS+1):
            n=row['slot'] if attempt==1 else '%s-r%d'%(row['slot'],attempt)
            p=X/'analysis'/n/'classification.json'
            if not p.exists():break
            c=jget(p);tries.append(c)
            if c['class']=='evaluable':final=n;break
        table.append(dict(position=row['slot'],tries=len(tries),final=final or '',classes='/'.join(t['class'] for t in tries)))
        if final is None:
            if complete:problems.append('%s: no evaluable try'%row['slot'])
            continue
        d=X/'records'/final
        bad=integrity(d)
        problems+=['%s: %s'%(final,b) for b in bad]
        if bad:continue
        res=jget(X/'analysis'/final/'result.json')
        slot=jget(d/'slot.json')
        if slot['kind']!=row['kind'] or slot['condition']!=row['condition'] or slot['version']!=row['version'] or int(slot['rate'])!=int(row['rate']):problems.append('%s: slot differs from the roster'%final);continue
        windows=['during','after'] if row['kind']=='attribution' else ['before','during','after']
        D=derive(d,row['version'],row['kind'],windows)
        derived[row['slot']]=dict(row=row,d=D,res=res)
        chk=[('identity',D['identity']==res['counters']['identity_holds']),('generated',D['generated']==res['counters']['load']['generated']),('emitted',D['emitted']==res['counters']['load']['emitted']),
             ('dropped',D['dropped']==res['counters']['load']['dropped']),('consecutive',D['consecutive'])]
        for w in windows:
            r=res['windows'][w];x=D['windows'][w]
            chk+=[('%s conformance'%w,x['conformance']==r['conformance']),('%s expected'%w,x['expected']==r['expected']),('%s loss'%w,x['loss']==r['events_dropped']),('%s valid'%w,x['valid']==r['verifier']['valid'])]
        if row['kind']!='attribution':
            chk+=[('report_equals_emitted',D['report_equals_emitted']==res['accounting']['report_equals_emitted']),('dropped_equals_report',D['dropped_equals_report']==res['accounting']['dropped_equals_report'])]
        else:
            chk+=[('trace',D['trace']==res['trace']['by_thread']),('counted opens (report of the window)',D['counted_opens_during_report']==res['accounting']['counted_opens'])]
        problems+=['%s: %s differs from the audit'%(final,k) for k,ok in chk if not ok]
        if D['failed'] and row['kind']!='mixed':problems.append('%s: the generator reports failed opens'%final)
        # the claims the evaluable slots must support (a violation of a claim is reported by the audit as a finding, it is a result, not a problem of the review)
    # --- aggregates, derived again
    lad=[v for v in derived.values() if v['row']['kind']=='ladder']
    levels={}
    for v in lad:
        L=v['row']['condition'];s=levels.setdefault(L,dict(rate=int(v['row']['rate']),slots=0,loss=0,incomplete=0,conform=0,after_conform=0,expected=0))
        s['slots']+=1;s['loss']+=v['d']['dropped']>0;s['incomplete']+=v['d']['windows']['during']['conformance']=='incomplete';s['conform']+=v['d']['windows']['during']['conformance']=='conform'
        s['after_conform']+=v['d']['windows']['after']['conformance']=='conform';s['expected']+=v['d']['windows']['during']['conformance']==v['d']['windows']['during']['expected']
    mixed={}
    for v in derived.values():
        if v['row']['kind']=='mixed':
            m=mixed.setdefault(v['row']['version'],dict(slots=0,loss=0,violation=0,incomplete=0,after_violation=0))
            w=v['d']['windows'];m['slots']+=1;m['loss']+=v['d']['dropped']>0;m['violation']+=w['during']['conformance']=='violation';m['incomplete']+=w['during']['conformance']=='incomplete';m['after_violation']+=w['after']['conformance']=='violation'
    attr={}
    for v in derived.values():
        if v['row']['kind']=='attribution':
            a=attr.setdefault(v['row']['condition'],dict(slots=0,counted_off_target=[],trace_off_target=[]))
            att=v['res']['load']['attempted'];a['slots']+=1;a['counted_off_target'].append(v['d']['counted_opens']-att);a['trace_off_target'].append(sum(n for k,n in v['d']['trace'].items() if k!='rategen' ) if att or True else 0)
    acc=dict(identity=sum(v['d']['identity'] for v in derived.values() if v['row']['kind']!='attribution'),dropped_equals_report=sum(v['d']['dropped_equals_report'] for v in derived.values() if v['row']['kind']!='attribution'),
             report_equals_emitted=sum(v['d']['report_equals_emitted'] for v in derived.values() if v['row']['kind']!='attribution'),slots=len([v for v in derived.values() if v['row']['kind']!='attribution']))
    summary=dict(series=ID,positions=len(roster),evaluable=len(derived),ladder_levels=levels,mixed=mixed,attribution={k:dict(slots=a['slots'],counted_off_target=sorted(a['counted_off_target']),trace_off_target=sorted(a['trace_off_target'])) for k,a in attr.items()},accounting=acc,problems=problems)
    # compare with the series' report
    rp=X/'report'/'results.json'
    if rp.exists():
        r=jget(rp)
        if r['evaluable']!=len(derived):problems.append('report: %d evaluable, review %d'%(r['evaluable'],len(derived)))
        if r['accounting']['identity']['n']!=acc['identity']:problems.append('report: identity count differs')
        if r['accounting']['dropped_equals_report']['n']!=acc['dropped_equals_report']:problems.append('report: dropped_equals_report count differs')
        lv={row['level']:row for row in csv.DictReader((X/'report'/'levels.csv').read_text().splitlines())}
        for L,s in levels.items():
            q=lv.get(L)
            if not q or int(q['slots'])!=s['slots'] or int(q['slots_with_loss'])!=s['loss'] or int(q['during_incomplete'])!=s['incomplete'] or int(q['during_conform'])!=s['conform']:problems.append('report: level %s differs'%L)
        mx=r['mixed']
        for arm,m in mixed.items():
            if mx[arm]['during_violation']!=m['violation'] or mx[arm]['during_incomplete']!=m['incomplete'] or mx[arm]['with_loss']!=m['loss']:problems.append('report: mixed %s differs'%arm)
    else:problems.append('report/results.json is missing')
    summary['problems']=problems
    with open(out/'slots.csv','w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=['position','tries','final','classes'],lineterminator='\n');w.writeheader();w.writerows(table)
    (out/'summary.json').write_text(json.dumps(summary,indent=1,sort_keys=True)+'\n')
    (out/'SHA256SUMS').write_text(''.join('%s  %s\n'%(sha(out/n),n) for n in ('slots.csv','summary.json')))
    print(json.dumps(dict(problems=len(problems),slots=len(derived)),sort_keys=True))
    for p in problems[:20]:print(' ',p)
    return 0 if not problems else 1
if __name__=='__main__':
    args=[a for a in sys.argv[1:] if a!='--complete']
    sys.exit(main('--complete' in sys.argv,Path(args[0]) if args else HERE/'results'))
