"""E5 aggregate analysis. Stdlib only, read-only on the acquisition, deterministic.

Usage: python3 -B eanalyze.py [out_dir]
Reads  protocol/E5-R2-20261217-A/slots.csv and, for every try of the position, experiments/E5/E5-R2-20261217-A/analysis/<slot>/{classification.json,result.json}
       (a retry is `<slot>-r2`; the final try of the position is the one reported, both are kept).
Writes apps.csv, results.json, table.md in out_dir (default: report/ next to this file).

Counting. One position is one application run under its frozen policy with a seed and a mix that differ from the profiling run. `success` is the judgement of the task by the
application's own load tool (e5apps.judge); `refusals` is the number of operations that the agent refused for the Pod (exec, file open, connect), all of which are false refusals
because every operation of the run is legitimate. The analysis is descriptive: it makes no claim about other applications, other mixes, other agent settings or other builds."""
import csv,json,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
Y=HERE.parent
C=Y.parents[2]
N=C/'protocol'/Y.name
ANALYSIS=Y/'analysis'
MAX_ATTEMPTS=2
def j(path):return json.loads(Path(path).read_text())
def name(row,attempt):return row['slot'] if attempt==1 else '%s-r%d'%(row['slot'],attempt)

def load():
    roster=list(csv.DictReader((N/'slots.csv').read_text().splitlines()))
    tries=[];final=[]
    for row in roster:
        mine=[]
        for attempt in range(1,MAX_ATTEMPTS+1):
            n=name(row,attempt)
            p=ANALYSIS/n/'classification.json'
            if not p.exists():break
            c=j(p);mine.append(c)
            tries.append(dict(position=row['slot'],slot=n,attempt=attempt,**{'class':c['class']},reason=c['reason']))
            if c['class']=='evaluable':break
        final.append((row,mine[-1] if mine else None))
    return roster,tries,final

def flat(v):return json.dumps(v,sort_keys=True) if isinstance(v,(dict,list)) else v

def main(out):
    out.mkdir(parents=True,exist_ok=True)
    roster,tries,final=load()
    rows=[];slots=[]
    for row,c in final:
        if c is None or c['class']!='evaluable':
            slots.append(dict(position=row['slot'],slot=c['slot'] if c else '',**{'class':c['class'] if c else 'not run'},reason=c['reason'] if c else ''));continue
        r=j(ANALYSIS/c['slot']/'result.json')
        c_=r['counters']
        slots.append(dict(position=row['slot'],slot=c['slot'],**{'class':'evaluable'},reason='complete'))
        rows.append(dict(position=row['slot'],slot=c['slot'],app=r['app'],run=r['run'],success=r['success'],facts=r['facts'],verify=r['verify'],load_seconds=r['load_seconds'],commands=r['commands'],
                         exec_allowed=c_['execAllowed'],exec_denied=c_['execDenied'],file_allowed=c_['fileOpenAllowed'],file_denied=c_['fileOpenDenied'],connect_allowed=c_['connectAllowed'],
                         connect_denied=c_['connectDenied'],device_allowed=c_['deviceAccessAllowed'],device_denied=c_['deviceAccessDenied'],refusals=r['refusals'],events_dropped=r['events_dropped'],reports=r['reports']))
    if rows:
        fields=list(rows[0])
        with (out/'apps.csv').open('w',newline='') as f:
            w=csv.writer(f,lineterminator='\n');w.writerow(fields)
            for r in rows:w.writerow([flat(r[k]) for k in fields])
    results=dict(series=Y.name,positions=len(roster),evaluable=sum(1 for s in slots if s['class']=='evaluable'),tries=tries,slots=slots,apps=rows,
                 task_success=sum(1 for r in rows if r['success']),false_refusals=sum(r['refusals'] for r in rows))
    (out/'results.json').write_text(json.dumps(results,indent=2,sort_keys=True)+'\n')
    md=['# E5 results (%s)'%Y.name,'','Positions: %d, evaluable: %d. Tries kept: %d. Task succeeded in %d of %d runs; refusals by the agent: %d.'%(len(roster),results['evaluable'],len(tries),results['task_success'],len(rows),results['false_refusals']),'']
    md+=['| application | task | exec allowed / refused | file opens allowed / refused | device opens allowed / refused | connects allowed / refused | load s | events dropped |','|---|---|---|---|---|---|---|---|']
    for r in rows:
        md.append('| %s | %s | %d / %d | %d / %d | %d / %d | %d / %d | %g | %d |'%(r['app'],'success' if r['success'] else 'FAILED',r['exec_allowed'],r['exec_denied'],r['file_allowed'],r['file_denied'],r['device_allowed'],r['device_denied'],r['connect_allowed'],r['connect_denied'],r['load_seconds'],r['events_dropped']))
    (out/'table.md').write_text('\n'.join(md)+'\n')
    return results

if __name__=='__main__':
    r=main(Path(sys.argv[1]) if len(sys.argv)>1 else HERE)
    print(json.dumps(dict(positions=r['positions'],evaluable=r['evaluable'],success=r['task_success'],refusals=r['false_refusals'])))
