"""S8 acquisition, one unit at a time, one writer.

A unit is either three sequential delay starts (50, 250 and 1000 ms in a hashed order) or one concurrent series of
10 or 50 Pods. Every start ends in exactly one class (s8class.py) and one `classified` ledger event, so no start
leaves the counts. A series that is not usable (more than 20 % of its Pods non evaluable or suspended) is kept and
repeated with new slots up to MAX_ATTEMPTS. An anomaly or an unclassified audit error holds the series."""
import json,os,sys,time
from pathlib import Path
from controller import *
import s8class,s8cfg
import roster as plan_lib

def plan_units(first_unit=1):
    by=plan_lib.by_unit()
    return [(u,by[u['unit']]) for u in plan_lib.units()][first_unit-1:]

def unit_seconds(u):return s8cfg.UNIT_SECONDS['D' if u['kind']=='delay' else 'C']

def slot_name(row,attempt):return row['slot'] if attempt==1 else row['slot']+'-r%d'%attempt

def classification_path(root,slot):return root/'analysis'/slot/'classification.json'

def classify_start(root,row,d,report,error,incomplete=None,analysis=None):
    """Write the classification of one start and return it. report or error comes from the audit, incomplete from the seal."""
    slot=row['slot']
    analysis=analysis or root/'analysis'
    probe=d/'probe.jsonl'
    started=probe.is_file() and s8class.application_ran(rows(probe))
    if report is not None and not incomplete:
        cls,reason=s8class.classify_report(report)
    else:
        cls,reason=s8class.classify_error(incomplete or error or 'no audit result',started=started)
    out=dict(slot=slot,unit=row['unit'],attempt=int(row.get('attempt',1)),stratum=row['stratum'],delay_ms=int(row['delay_ms']),
        concurrency=int(row['concurrency']),member=int(row['member']),**{'class':cls},reason=reason,
        attested=bool(report and report.get('attested')),result=sha(analysis/slot/'result.json') if report is not None and not incomplete else None,
        error=(incomplete or error or None))
    (analysis/slot).mkdir(parents=True,exist_ok=True)
    write_new(analysis/slot/'classification.json',out)
    return out

def ledger_units(events):
    out={}
    for e in events:
        out.setdefault((e['unit'],int(e.get('attempt',1))),[]).append(e)
    return out

def resume(root,plan):
    """Units already finished in the ledger, with their classifications. An open unit stops the run."""
    ledger=root/'ledger.jsonl'
    events=rows(ledger) if ledger.exists() else []
    groups=ledger_units(events)
    finished=[];classes={}
    for u,members in plan:
        attempts=sorted(a for (name,a) in groups if name==u['unit'])
        if not attempts:break
        last=attempts[-1]
        mine=groups[(u['unit'],last)]
        slots={slot_name(m,last) for m in members}
        for e in mine:require(e['slot'] in slots and e['series']==root.name,'foreign slot')
        kinds={}
        for e in mine:kinds.setdefault(e['slot'],[]).append(e['event'])
        require(set(kinds)==slots and all(k==['reserved','sealed','classified'] or sorted(k)==['classified','reserved','sealed'] for k in kinds.values()),'open unit')
        tally=[]
        for e in [x for x in mine if x['event']=='classified']:
            require(sha(classification_path(root,e['slot']))==e['summary'],'classification changed')
            tally.append(get(classification_path(root,e['slot'])))
        counts=s8class.tally(tally)
        verdict=s8class.series_verdict(counts) if u['kind']=='series' else 'usable'
        classes[u['unit']]=dict(attempts=last,counts=counts,verdict=verdict)
        if verdict=='inconclusive' and last<s8cfg.MAX_ATTEMPTS:break
        require(verdict in ('usable','inconclusive'),'held unit in ledger')
        finished.append(u['unit'])
    return finished,classes

def ledger_classify(root,row,classification):
    from run import record
    record(root/'ledger.jsonl',event='classified',series=root.name,slot=row['slot'],unit=row['unit'],attempt=int(row.get('attempt',1)),
           **{'class':classification['class']},reason=classification['reason'],summary=sha(classification_path(root,row['slot'])))

def hold(root,publish,unit,slot,error):
    from run import record
    write_new(root/'HOLD.json',dict(unit=unit,slot=slot,error=str(error)[:300]))
    record(root/'ledger.jsonl',event='hold',unit=unit,slot=slot,series=root.name)
    publish(root,'hold-'+unit)

def run_delay_unit(root,private,publish,progress,u,members,attempt,expected_boot):
    from run import drive
    from verify import verify
    from protect import filter_trace
    out=[]
    for row in members:
        row=dict(row,attempt=attempt)
        name=row['slot'];d=root/'records'/name;analysis=root/'analysis'/name
        require(not d.exists() and not analysis.exists(),'already used')
        check_clock(private)
        drive(name,'revision','S1',False,extra=dict(unit=row['unit'],stratum=row['stratum'],delay_ms=int(row['delay_ms']),concurrency=1,
              member=int(row['member']),attempt=attempt),group='records')
        filter_trace(d)
        report=error=None
        try:
            report=audit(d,analysis,verify,dict(version='revision',condition='S1'),private)
            require(report['boot']==expected_boot,'boot change')
        except BaseException as e:
            error=type(e).__name__+': '+str(e)[:300]
        c=classify_start(root,row,d,report,error)
        require(c['class'] in ('evaluable','non_evaluable','suspended'),'start held: '+c['class']+' '+c['reason'])
        ledger_classify(root,row,c)
        out.append(c)
    return out

def run_series_unit(root,private,publish,progress,u,members,attempt,expected_boot):
    from series import Series,audit_series
    rows_=[dict(r,slot=slot_name(r,attempt),attempt=attempt) for r in members]
    for r in rows_:
        require(not (root/'records'/r['slot']).exists() and not (root/'analysis'/r['slot']).exists(),'already used')
    check_clock(private)
    s=Series(rows_,False)
    members_=s.run()
    progress(f"{u['unit']}-a{attempt}-run")
    results=audit_series(members_,root/'analysis',skip=set(s.incomplete))
    progress(f"{u['unit']}-a{attempt}-audit")
    out=[]
    for row,d in members_:
        report,error=(results.get(row['slot']) or (None,None))
        if report is not None:require(report['boot']==expected_boot,'boot change')
        error=error or s.errors.get(row['slot'])
        c=classify_start(root,row,d,report,error if report is None else None,s.incomplete.get(row['slot']))
        ledger_classify(root,row,c)
        out.append(c)
    return out

def execute(root,private,publish,progress):
    """Call only within the approved guarded session. publish must confirm the remote SHA."""
    preflight(root,private)
    require((root/'ledger.jsonl').exists() or check_clock(private)<=8400,'formal admission cutoff')
    sys.path.insert(0,str(root))
    from run import here
    from setup import clean
    require(here==root.resolve(),'wrong runner')
    plan=segment.select(root)
    expected_boot=get(root/'enrolled.json')['worker']['boot']
    require(expected_boot and all(get(d/'before.json')['boot']==expected_boot for d in (root/'calibration').iterdir() if d.is_dir() and (d/'before.json').exists()),'pilot boot change')
    with lock(private.parent/'runtimeguard-s.lock'):
        finished,classes=resume(root,plan)
        existing={p.name for p in (root/'records').glob('*')} if (root/'records').exists() else set()
        for name in existing:require(name.startswith('series-') or name.split('-r')[0] in {r['slot'] for _,m in plan for r in m},'orphan directory')
        for u,members in plan:
            if u['unit'] in finished:continue
            attempt=(classes[u['unit']]['attempts']+1) if u['unit'] in classes else 1
            while True:
                preflight(root,private)
                stop=private/'stop-after-unit.json'
                if stop.exists():
                    request=get(stop)
                    require(request['reservation_id']==get(private/'reservation.json')['reservation_id'],'unbound stop')
                    require(finished,'no completed unit')
                    write_new(root/'segment-stop.json',segment.boundary(root,plan,'operator requested boundary'))
                    publish(root,'segment-stop')
                    return dict(status='segment closed',units=len(finished))
                try:check_clock(private,unit_seconds=unit_seconds(u))
                except ValueError as exc:
                    if str(exc) not in ('insufficient block allowance','insufficient block clock headroom','insufficient publication headroom'):raise
                    require(finished,'no completed unit')
                    write_new(root/'segment-stop.json',segment.boundary(root,plan,str(exc)))
                    publish(root,'segment-stop')
                    return dict(status='segment closed',units=len(finished))
                require(clean()['boot']==expected_boot,'worker boot before unit')
                progress(f"{u['unit']}-a{attempt}-start")
                try:
                    if u['kind']=='delay':result=run_delay_unit(root,private,publish,progress,u,members,attempt,expected_boot)
                    else:result=run_series_unit(root,private,publish,progress,u,members,attempt,expected_boot)
                except BaseException as e:
                    hold(root,publish,u['unit'],'unit',e)
                    raise
                counts=s8class.tally(result)
                verdict=s8class.series_verdict(counts) if u['kind']=='series' else 'usable'
                print(json.dumps(dict(unit=u['unit'],attempt=attempt,verdict=verdict,counts=counts),sort_keys=True),flush=True)
                if verdict=='held':
                    hold(root,publish,u['unit'],'unit','anomaly or unclassified start')
                    raise ValueError('held unit '+u['unit'])
                if verdict=='inconclusive' and attempt<s8cfg.MAX_ATTEMPTS:
                    publish(root,f"{u['unit']}-a{attempt}")
                    attempt+=1
                    continue
                break
            finished.append(u['unit'])
            if u['kind']=='series' or time.time()-int((private/'latest').read_text())>=1200:publish(root,u['unit'])
        publish(root,'acquisition-units-complete')
        return dict(status='complete',units=len(finished))

def run_pilots(root,private,progress):
    """Three calibration starts before the freeze: one delay start, one series of 10 Pods, one series of 50 Pods."""
    from run import drive
    from verify import verify
    from protect import filter_trace
    from series import Series,audit_series
    replay=private/'replay'
    out={}
    row=dict(slot='pilot-delay-250',unit='pilot-d',stratum='delay_250',delay_ms=250,concurrency=1,member=1,attempt=1)
    d=root/'calibration'/row['slot']
    check_clock(private)
    try:
        drive(row['slot'],'revision','S1',True,extra=dict(unit=row['unit'],stratum=row['stratum'],delay_ms=250,concurrency=1,member=1,attempt=1),group='calibration')
    finally:
        if d.exists():filter_trace(d)
    report=error=None
    try:report=audit(d,replay/row['slot'],verify,dict(version='revision',condition='S1'),private)
    except BaseException as e:error=type(e).__name__+': '+str(e)[:300]
    c=classify_start(root,row,d,report,error,analysis=replay)
    require(c['class']=='evaluable','delay pilot not evaluable: '+c['reason'])
    out['delay']=dict(slot=c['slot'],**{'class':c['class']},reason=c['reason'])
    progress('pilot-delay')
    for key,n in (('series10',10),('series50',50)):
        rows_=[dict(slot=f'pilot-c{n}-{i:02d}',unit=f'pilot-c{n}',stratum=f'conc_{n}',delay_ms=0,concurrency=n,member=i,version='revision',condition='S1',attempt=1) for i in range(1,n+1)]
        check_clock(private)
        s=Series(rows_,True)
        members=s.run()
        progress(f'pilot-{key}-run')
        results=audit_series(members,replay,skip=set(s.incomplete))
        classes=[]
        for row,d in members:
            report,error=(results.get(row['slot']) or (None,None))
            classes.append(classify_start(root,row,d,report,error if report is None else None,s.incomplete.get(row['slot']) or (s.errors.get(row['slot']) if report is None else None),analysis=replay))
        counts=s8class.tally(classes)
        verdict=s8class.series_verdict(counts)
        out[key]=dict(unit=f'pilot-c{n}',verdict=verdict,counts=counts)
        require(verdict=='usable','pilot series not usable: '+key+' '+json.dumps(counts,sort_keys=True))
        progress(f'pilot-{key}')
    write_new(root/'calibration'/'pilots.json',out)
    return out
