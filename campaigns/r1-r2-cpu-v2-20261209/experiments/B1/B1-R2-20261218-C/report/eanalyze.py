"""B1 aggregate analysis (R2.10: event loss and the INCOMPLETE verdict of the signed report). Stdlib only, read-only on the acquisition, deterministic.

Usage: python3 -B eanalyze.py [out_dir]
Reads  protocol/<series>/{slots.csv,applications.json} and, for every try of every position, experiments/B1/<series>/analysis/<slot>/{classification.json,result.json}
       (a retry is `<slot>-r2`, `<slot>-r3`; the final try of a position is the one reported, every try is kept in the accounting).
Writes slots.csv (accounting of the positions and tries), ladder.csv (one row per ladder slot), levels.csv (one row per offered rate), mixed.csv, attribution.csv, attribution_levels.csv,
       accounting.csv (one row per slot: identities between the node counters and the signed reports), windows.csv (one row per signed report), findings.csv, results.json and table.md in out_dir
       (default: report/ next to this file).

What is measured. A generator opens a file in a loop for LOAD_S seconds at an offered rate (opens per second, 0 = no limit) inside one Pod of the node whose agent has a 1 MiB ring buffer on
2 CPUs. The agent counts per node: Generated (events produced by its kernel hooks), Emitted (events written to the ring buffer) and Dropped (events refused by a full ring buffer); Generated = Emitted +
Dropped must hold. The signed report of the window that holds the load says `incomplete` when events were dropped in the window (eventsDroppedSinceLastEvidence > 0) and a refusal is not
recorded; a recorded refusal gives `violation`. Everything here is descriptive: it reports what happened on this node, with these three repetitions per level, and claims nothing about other
rates, other kernels or other hardware."""
import csv,json,math,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
Y=HERE.parent
C=Y.parents[2]
N=C/'protocol'/Y.name
ANALYSIS=Y/'analysis'
MAX_ATTEMPTS=3
def j(path):return json.loads(Path(path).read_text())
def name(row,attempt):return row['slot'] if attempt==1 else '%s-r%d'%(row['slot'],attempt)
def rows_of(p):
    with open(p,newline='') as f:return list(csv.DictReader(f))
def mean(v):return sum(v)/len(v) if v else None
def write_csv(path,rows):
    if not rows:return
    fields=[]
    for r in rows:
        for k in r:
            if k not in fields:fields.append(k)
    with open(path,'w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=fields,lineterminator='\n');w.writeheader()
        for r in rows:w.writerow({k:('' if r.get(k) is None else r.get(k)) for k in fields})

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
            tries.append(dict(position=row['slot'],slot=n,unit=row['unit'],condition=row['condition'],kind=row['kind'],arm=row['version'],attempt=attempt,**{'class':c['class']},reason=c['reason']))
            if c['class']=='evaluable':break
        final.append((row,mine[-1] if mine else None))
    return roster,tries,final

def flag(r,key):return None if r is None else r.get(key)
def main(out):
    out.mkdir(parents=True,exist_ok=True)
    roster,tries,final=load()
    ev=[]                              # (row, result) for every position whose final try is evaluable
    positions=[]
    for row,c in final:
        res=None
        if c is not None and c['class']=='evaluable':
            res=j(ANALYSIS/c['slot']/'result.json');ev.append((row,res))
        positions.append(dict(position=row['slot'],unit=row['unit'],kind=row['kind'],level=row['condition'],arm=row['version'],rate=row['rate'],repeat=row['repeat'],
                              final_slot=c['slot'] if c else None,final_class=c['class'] if c else 'not run',reason=c['reason'] if c else '',tries=len([t for t in tries if t['position']==row['slot']])))
    planned=len(roster);evaluable=len(ev)
    ladder=[];wins=[];acct=[];finds=[];mixed=[];attr=[]
    for row,r in ev:
        d=r['windows']['during'];cn=r['counters']['load'];ac=r['accounting']
        for w,x in r['windows'].items():
            wins.append(dict(slot=r['name'],position=row['slot'],kind=r['kind'],arm=r['arm'],level=r['level'],window=w,sequence=x['sequence'],conformance=x['conformance'],expected=x['expected'],as_expected=x['as_expected'],
                             loss=x['loss'],violation=x['violation'],events_dropped=x['events_dropped'],drop_count=x['drop_count'],processed=sum(v for k,v in x['behavior_delta'].items()),verifier_valid=x['verifier']['valid'],
                             verifier_authorized_and_compliant=x['verifier']['authorized_and_compliant'],verifier_as_expected=x['verifier_as_expected']))
        for f in r['findings']:finds.append(dict(position=row['slot'],slot=r['name'],kind=r['kind'],level=r['level'],arm=r['arm'],finding=f))
        base=dict(position=row['slot'],slot=r['name'],kind=r['kind'],arm=r['arm'],level=r['level'],offered_rate=r['offered_rate'],repeat=row['repeat'])
        if r['kind']!='attribution':
            acct.append(dict(base,generated=cn['generated'],emitted=cn['emitted'],dropped=cn['dropped'],identity_holds=r['counters']['identity_holds'],report_processed=ac['report_processed'],
                             report_equals_emitted=ac['report_equals_emitted'],report_events_dropped=ac['report_events_dropped'],dropped_equals_report=ac['dropped_equals_report'],
                             drop_count_equals_report=ac['drop_count_equals_report'],off_target_events=ac['off_target_events']))
        if r['kind']=='ladder':
            ladder.append(dict(base,attempted=r['load']['attempted'],achieved_rate=round(r['load']['achieved_rate']),generated=cn['generated'],emitted=cn['emitted'],dropped=cn['dropped'],loss_fraction=r['counters']['loss_fraction'],
                               report_events_dropped=d['events_dropped'],before=r['windows']['before']['conformance'],during=d['conformance'],after=r['windows']['after']['conformance'],expected_during=d['expected'],
                               verifier_valid_during=d['verifier']['valid'],agent_cores=r['agent']['agent_cores'],host_busy=r['agent']['host_busy']))
        elif r['kind']=='mixed':
            mixed.append(dict(base,attempted=r['load']['attempted'],dropped=cn['dropped'],loss_fraction=r['counters']['loss_fraction'],before=r['windows']['before']['conformance'],during=d['conformance'],after=r['windows']['after']['conformance'],
                              expected_during=d['expected'],violation_in_during=d['violation'],verifier_valid_during=d['verifier']['valid'],verifier_authorized_and_compliant_during=d['verifier']['authorized_and_compliant']))
        else:
            t=r['trace']
            opens_total=sum(r['windows']['after']['behavior'].get(k,0) for k in ('fileOpenAllowed','fileOpenDenied'))   # cumulative count of the last report, issued after the load; the `during` report of these slots may be taken before the load ends
            attr.append(dict(base,iterations=r['load']['iterations'],opens_attempted=r['load']['attempted'],counted_opens=opens_total,counted_off_target=opens_total-r['load']['attempted'],counted_opens_during_report=ac['counted_opens'],node_generated=ac['node_generated'],node_generated_minus_trace=ac['node_generated']-t['total'],trace_total=t['total'],
                             trace_generator=t['generator_opens'],trace_off_target=t['other_opens'],trace_by_thread=json.dumps(t['by_thread'],sort_keys=True),during=d['conformance'],
                             exec_denied=r['windows']['during']['behavior'].get('execDenied',0)))
    # --- one row per offered rate
    levels=[]
    order=[]
    for r in ladder:
        if r['level'] not in order:order.append(r['level'])
    order.sort(key=lambda L:(int(next(x['offered_rate'] for x in ladder if x['level']==L))==0,int(next(x['offered_rate'] for x in ladder if x['level']==L))))
    for L in order:
        s=[r for r in ladder if r['level']==L]
        loss=[r for r in s if r['dropped']>0]
        levels.append(dict(level=L,offered_rate=s[0]['offered_rate'],slots=len(s),achieved_rate_mean=round(mean([r['achieved_rate'] for r in s])),slots_with_loss=len(loss),
                           dropped_min=min(r['dropped'] for r in s),dropped_max=max(r['dropped'] for r in s),loss_fraction_mean=mean([r['loss_fraction'] for r in s]),
                           loss_fraction_min=min(r['loss_fraction'] for r in s),loss_fraction_max=max(r['loss_fraction'] for r in s),
                           during_incomplete=len([r for r in s if r['during']=='incomplete']),during_conform=len([r for r in s if r['during']=='conform']),after_conform=len([r for r in s if r['after']=='conform']),
                           before_conform=len([r for r in s if r['before']=='conform']),as_expected=len([r for r in s if r['during']==r['expected_during']]),
                           verifier_valid_during=len([r for r in s if r['verifier_valid_during']]),agent_cores_mean=mean([r['agent_cores'] for r in s]),host_busy_mean=mean([r['host_busy'] for r in s])))
    alevels=[]
    for L in sorted({r['level'] for r in attr}):
        s=[r for r in attr if r['level']==L]
        alevels.append(dict(level=L,slots=len(s),opens_attempted=s[0]['opens_attempted'],counted_opens=sorted({r['counted_opens'] for r in s}).__repr__(),counted_off_target_mean=mean([r['counted_off_target'] for r in s]),
                            counted_off_target_min=min(r['counted_off_target'] for r in s),counted_off_target_max=max(r['counted_off_target'] for r in s),trace_off_target_mean=mean([r['trace_off_target'] for r in s]),
                            trace_off_target_min=min(r['trace_off_target'] for r in s),trace_off_target_max=max(r['trace_off_target'] for r in s),
                            trace_by_thread=json.dumps(sorted({r['trace_by_thread'] for r in s}))))
    # --- the claims, as counts
    def count(rows,pred):return dict(n=len([r for r in rows if pred(r)]),of=len(rows))
    loss_rows=[r for r in ladder if r['arm']=='revision']
    conf=dict(loss_incomplete=len([r for r in loss_rows if r['dropped']>0 and r['during']=='incomplete']),loss_other=len([r for r in loss_rows if r['dropped']>0 and r['during']!='incomplete']),
              noloss_conform=len([r for r in loss_rows if r['dropped']==0 and r['during']=='conform']),noloss_other=len([r for r in loss_rows if r['dropped']==0 and r['during']!='conform']))
    mx={}
    for arm in ('revision','unfixed'):
        s=[r for r in mixed if r['arm']==arm]
        mx[arm]=dict(slots=len(s),with_loss=len([r for r in s if r['dropped']>0]),during=sorted({r['during'] for r in s}),during_violation=len([r for r in s if r['during']=='violation']),during_incomplete=len([r for r in s if r['during']=='incomplete']),
                     after_violation=len([r for r in s if r['after']=='violation']),as_expected=len([r for r in s if r['during']==r['expected_during']]),verifier_valid_during=len([r for r in s if r['verifier_valid_during']]))
    lowest=next((l['offered_rate'] for l in levels if l['slots_with_loss']>0 and l['offered_rate']!=0),None) if levels else None
    never=[l['level'] for l in levels if l['slots_with_loss']==0]
    results=dict(series=Y.name,planned=planned,evaluable=evaluable,tries=len(tries),positions_not_evaluable=[p['position'] for p in positions if p['final_class']!='evaluable'],
                 accounting=dict(identity=count(acct,lambda r:r['identity_holds']),dropped_equals_report=count(acct,lambda r:r['dropped_equals_report']),report_equals_emitted=count(acct,lambda r:r['report_equals_emitted']),
                                 drop_count_equals_report=count(acct,lambda r:r['drop_count_equals_report'])),
                 windows=dict(as_expected=count(wins,lambda r:r['as_expected']),verifier_as_expected=count(wins,lambda r:r['verifier_as_expected'])),
                 ladder=dict(confusion=conf,lowest_level_with_loss=lowest,levels_without_loss=never),mixed=mx,findings=len(finds),
                 after_loss_returns_to_conform=count([r for r in ladder if r['dropped']>0],lambda r:r['after']=='conform'),
                 agent_cores=dict((l['level'],l['agent_cores_mean']) for l in levels))
    for fn,rs in (('slots.csv',positions),('tries.csv',tries),('ladder.csv',ladder),('levels.csv',levels),('mixed.csv',mixed),('attribution.csv',attr),('attribution_levels.csv',alevels),('accounting.csv',acct),('windows.csv',wins),('findings.csv',finds)):
        write_csv(out/fn,rs)
    (out/'results.json').write_text(json.dumps(results,indent=1,sort_keys=True)+'\n')
    md=['# B1 — results (generated by eanalyze.py)','','Positions planned %d, evaluable %d (tries %d).'%(planned,evaluable,len(tries)),'']
    md+=['## Ladder (revision agent, 2 CPUs, 1 MiB ring buffer, %d s of load)'%10,'','| level | offered /s | achieved /s (mean) | slots | with loss | loss % (min–max) | `during` incomplete | `during` conform | `after` conform | agent cores |','|---|---|---|---|---|---|---|---|---|---|']
    for l in levels:
        md.append('| %s | %s | %s | %d | %d | %.3f–%.3f | %d | %d | %d | %.2f |'%(l['level'],'unlimited' if l['offered_rate']==0 else l['offered_rate'],l['achieved_rate_mean'],l['slots'],l['slots_with_loss'],100*l['loss_fraction_min'],100*l['loss_fraction_max'],
                                                                                    l['during_incomplete'],l['during_conform'],l['after_conform'],l['agent_cores_mean']))
    md+=['','## Mixed case (one refused open, then the load at the unlimited rate)','','| arm | slots | with loss | `during` violation | `during` incomplete | `after` violation |','|---|---|---|---|---|---|']
    for arm,m in mx.items():md.append('| %s | %d | %d | %d | %d | %d |'%(arm,m['slots'],m['with_loss'],m['during_violation'],m['during_incomplete'],m['after_violation']))
    md+=['','## Attribution of the opens that are not the generator\'s','','| control | slots | opens attempted | counted off target (mean, min–max) | kernel record off target (mean, min–max) |','|---|---|---|---|---|']
    for a in alevels:md.append('| %s | %d | %d | %.1f (%d–%d) | %.1f (%d–%d) |'%(a['level'],a['slots'],a['opens_attempted'],a['counted_off_target_mean'],a['counted_off_target_min'],a['counted_off_target_max'],a['trace_off_target_mean'],a['trace_off_target_min'],a['trace_off_target_max']))
    md+=['','## Accounting','']+['- %s: %d of %d'%(k,v['n'],v['of']) for k,v in results['accounting'].items()]+['- windows as expected: %(n)d of %(of)d'%results['windows']['as_expected'],'- findings: %d'%len(finds),'']
    (out/'table.md').write_text('\n'.join(md)+'\n')
    return results
if __name__=='__main__':
    res=main(Path(sys.argv[1]) if len(sys.argv)>1 else HERE)
    print(json.dumps(res,indent=1,sort_keys=True)[:3000])
