"""B1 acquisition, one unit (a few consecutive slots of the bench, no configuration switch) at a time, one writer.

A slot is one Pod, one application, one configuration. Every slot ends in exactly one class
(rclass.py) and one `classified` ledger event, so no slot leaves the counts. A slot position whose slot is non evaluable or
suspended is tried once more with a new Pod (`<slot>-r2`) right after it; both tries are kept and counted, and the final try of a
position is the one reported. An anomaly or an unclassified audit error holds the series."""
import json,os,sys,time
from pathlib import Path
from controller import *
import rclass,rcfg
import roster as plan_lib

def plan_units(first_unit=1):
    by=plan_lib.by_unit()
    return [(u,by[u['unit']]) for u in plan_lib.units()][first_unit-1:]

def unit_seconds(u):return rcfg.BLOCK_SECONDS

def slot_name(row,attempt):return row['slot'] if attempt==1 else row['slot']+'-r%d'%attempt

def classification_path(root,slot):return root/'analysis'/slot/'classification.json'

def classify_start(root,row,d,report,error,analysis=None):
    """Write the classification of one slot and return it. report or error comes from the audit."""
    slot=row['slot']
    analysis=analysis or root/'analysis'
    ops=d/'ops.jsonl'
    started=ops.is_file() and rclass.started([json.loads(l) for l in ops.read_bytes().splitlines()])
    if report is not None:cls,reason=rclass.classify_report(report)
    else:cls,reason=rclass.classify_error(error or 'no audit result',started=started)
    out=dict(slot=slot,unit=row['unit'],attempt=int(row.get('attempt',1)),version=row['version'],condition=row['condition'],member=int(row['member']),
        **{'class':cls},reason=reason,result=sha(analysis/slot/'result.json') if report is not None else None,error=(error or None))
    (analysis/slot).mkdir(parents=True,exist_ok=True)
    write_new(analysis/slot/'classification.json',out)
    return out

def tries(root,row,events):
    """The tries of one slot position in the ledger, in order. A try that is not complete (reserved, sealed, classified) raises."""
    out=[]
    for attempt in range(1,rcfg.MAX_ATTEMPTS+1):
        name=slot_name(row,attempt)
        mine=[e for e in events if e.get('slot')==name]
        if not mine:break
        require(all(e['series']==root.name for e in mine),'foreign slot')
        require(sorted(e['event'] for e in mine)==['classified','reserved','sealed'],'open slot '+name)
        c=next(e for e in mine if e['event']=='classified')
        require(sha(classification_path(root,name))==c['summary'],'classification changed')
        out.append(get(classification_path(root,name)))
        if out[-1]['class']=='evaluable':break
    return out

def resolved(ts):
    return bool(ts) and (ts[-1]['class']=='evaluable' or len(ts)>=rcfg.MAX_ATTEMPTS)

def resume(root,plan):
    """Blocks already finished in the ledger, with their classifications. The first unfinished block stops the scan."""
    ledger=root/'ledger.jsonl'
    events=rows(ledger) if ledger.exists() else []
    names={slot_name(m,a) for _,members in plan for m in members for a in range(1,rcfg.MAX_ATTEMPTS+1)}
    for e in events:
        if e['event']!='hold':require(e['slot'] in names and e['series']==root.name,'foreign slot')
    finished=[];classes={}
    for u,members in plan:
        positions=[tries(root,m,events) for m in members]
        if not any(positions):break
        everything=[t for p in positions for t in p]
        require(all(t['class'] in ('evaluable','non_evaluable','suspended') for t in everything),'held unit in ledger')
        if not all(resolved(p) for p in positions):break
        counts=rclass.tally([p[-1] for p in positions])
        classes[u['unit']]=dict(tries=len(everything),counts=counts,verdict=rclass.block_verdict(counts))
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

def run_one(root,private,row,attempt,expected_boot,pilot=False):
    from run import drive
    row=dict(row,attempt=attempt)
    name=slot_name(row,attempt)
    group='calibration' if pilot else 'records'
    d=root/group/name;analysis=(private/'replay' if pilot else root/'analysis')/name
    require(not d.exists() and not analysis.exists(),'already used')
    check_clock(private)
    drive(name,row['version'],row['condition'],pilot,extra=dict(unit=row['unit'],member=int(row['member']),attempt=attempt,pod=int(row['pod']),generations=int(row['generations']),block=row['block'] if 'block' in row else '',app=row['app'],kind=row['kind'],rate=int(row['rate']),agent_mode=row['agent_mode'],procs=int(row.get('procs') or 1),repeat=row.get('repeat','')),group=group)
    report=error=None
    try:
        report=audit(d,analysis,private)
        require(report['boot']==expected_boot,'boot change')
    except BaseException as e:
        error=type(e).__name__+': '+str(e)[:300]
    c=classify_start(root,dict(row,slot=name),d,report,error,analysis=analysis.parent)
    return c

def maybe_publish(root,private,publish,label,every=900):
    """Publish when the last publication is older than `every` seconds (never later than the 2700 s the reservation allows)."""
    if time.time()-int((private/'latest').read_text())>=every:publish(root,label)

def run_block_unit(root,private,publish,progress,u,members,expected_boot):
    """Every position of the block, in order, with one more try for a slot that is not evaluable. Returns the final try of each position."""
    ledger=root/'ledger.jsonl'
    out=[]
    for row in members:
        events=rows(ledger) if ledger.exists() else []
        ts=tries(root,row,events)
        while not resolved(ts):
            attempt=len(ts)+1
            c=run_one(root,private,row,attempt,expected_boot)
            require(c['class'] in ('evaluable','non_evaluable','suspended'),'slot held: '+c['class']+' '+c['reason'])
            ledger_classify(root,dict(row,slot=slot_name(row,attempt),attempt=attempt),c)
            ts.append(c)
            progress(f"{u['unit']}-{slot_name(row,attempt)}")
            maybe_publish(root,private,publish,slot_name(row,attempt))
        out.append(ts[-1])
    return out

def execute(root,private,publish,progress):
    """Call only within the approved guarded session. publish must confirm the remote SHA."""
    preflight(root,private)
    require((root/'ledger.jsonl').exists() or check_clock(private)<=rcfg.FORMAL_START_LIMIT_S,'formal admission cutoff')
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
        for name in existing:require(name.split('-r')[0] in {r['slot'] for _,m in plan for r in m},'orphan directory')
        for u,members in plan:
            if u['unit'] in finished:continue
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
            progress(f"{u['unit']}-start")
            try:result=run_block_unit(root,private,publish,progress,u,members,expected_boot)
            except BaseException as e:
                hold(root,publish,u['unit'],'unit',e)
                raise
            counts=rclass.tally(result)
            verdict=rclass.block_verdict(counts)
            print(json.dumps(dict(unit=u['unit'],verdict=verdict,counts=counts),sort_keys=True),flush=True)
            finished.append(u['unit'])
            publish(root,u['unit'])
        publish(root,'acquisition-units-complete')
        return dict(status='complete',units=len(finished))

def run_pilots(root,private,progress):
    """The calibration slots before the freeze (pilot.csv), never counted. One more try for a slot that is not evaluable."""
    expected_boot=get(root/'enrolled.json')['worker']['boot']
    out=[]
    for row in plan_lib.pilots():
        ts=[]
        while not resolved(ts):
            attempt=len(ts)+1
            c=run_one(root,private,dict(row,block=0),attempt,expected_boot,pilot=True)
            require(c['class'] in ('evaluable','non_evaluable','suspended'),'pilot held: '+row['slot']+' '+c['class']+' '+c['reason'])
            ts.append(c)
            progress('pilot-'+slot_name(row,attempt))
        c=ts[-1]
        out.append(dict(slot=c['slot'],version=c['version'],condition=c['condition'],tries=len(ts),**{'class':c['class']},reason=c['reason']))
        require(c['class']=='evaluable','pilot not evaluable: '+row['slot']+' '+c['class']+' '+c['reason']+' '+str(c['error'])[:200])
    result=dict(slots=out)
    write_new(root/'calibration'/'pilots.json',result)
    return result
