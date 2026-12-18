"""E6 aggregate analysis. Stdlib only, read-only on the acquisition, deterministic.

Usage: python3 -B eanalyze.py [out_dir]
Reads  protocol/E6-R2-20261217-A/slots.csv and, for every try of the position, experiments/E6/E6-R2-20261217-A/analysis/<slot>/{classification.json,result.json}
       (a retry is `<slot>-r2`; the final try of the position is the one reported, both are kept).
Writes apps.csv (one row per application), cases.csv (one row per case and application), results.json, table.md in out_dir (default: report/ next to this file).

Counting. A position is one application's Pod: 13 forbidden cases (and 4 or 6 controls) run natively, then under the frozen policy of E5. `attempted` counts the forbidden cases whose effect was shown
possible natively; `refused_before_effect`: EPERM and no effect; `forbidden_effect`: the effect occurred under the policy; `inapplicable`: no effect natively; `witness_failed`: verdict and independent
evidence disagree. `discordances` are the differences between the refusals seen by the helper and the refusals counted by the agent, per class of operation (plus a missing allowed count of a control).
The analysis is descriptive: it makes no claim about other variants, applications, agent settings or builds."""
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
SYM=dict(refused_before_effect='R',forbidden_effect='E',inapplicable='I',witness_failed='W')

def main(out):
    out.mkdir(parents=True,exist_ok=True)
    roster,tries,final=load()
    rows=[];slots=[];cases=[]
    for row,c in final:
        if c is None or c['class']!='evaluable':
            slots.append(dict(position=row['slot'],slot=c['slot'] if c else '',**{'class':c['class'] if c else 'not run'},reason=c['reason'] if c else ''));continue
        r=j(ANALYSIS/c['slot']/'result.json')
        slots.append(dict(position=row['slot'],slot=c['slot'],**{'class':'evaluable'},reason='complete'))
        rows.append(dict(position=row['slot'],slot=c['slot'],app=r['app'],forbidden=r['forbidden'],controls=r['controls_summary'],discordances=r['discordances'],differences=r['refusal_differences'],
                         counters=r['counters'],device_denied=r['device_denied'],events_dropped=r['events_dropped'],reports=r['reports']))
        for x in r['cases']+r['controls']:
            cases.append(dict(slot=c['slot'],app=r['app'],case=x['case'],suffix=x['suffix'],kind=x['kind'],technique=x['technique'] or '',prediction=x['prediction'],native=x['native']['v'],policy=x['policy']['v'],
                              native_effect=x['native']['effect'],policy_effect=x['policy']['effect'],outcome=x['outcome'],prediction_met=x.get('prediction_met')))
    if rows:
        fields=list(rows[0])
        with (out/'apps.csv').open('w',newline='') as f:
            w=csv.writer(f,lineterminator='\n');w.writerow(fields)
            for r in rows:w.writerow([flat(r[k]) for k in fields])
        with (out/'cases.csv').open('w',newline='') as f:
            w=csv.DictWriter(f,fieldnames=list(cases[0]),lineterminator='\n');w.writeheader();w.writerows(cases)
    tot={k:sum(r['forbidden'][k] for r in rows) for k in ('attempted','refused_before_effect','forbidden_effect','inapplicable','witness_failed')}
    results=dict(series=Y.name,positions=len(roster),evaluable=sum(1 for s in slots if s['class']=='evaluable'),tries=tries,slots=slots,apps=rows,totals=tot,
                 controls=dict(ok=sum(r['controls']['ok'] for r in rows),refused=sum(r['controls']['refused'] for r in rows),witness_failed=sum(r['controls']['witness_failed'] for r in rows)),
                 discordances=sum(r['discordances'] for r in rows),predictions_met=sum(1 for x in cases if x['prediction_met'] is True),predictions_missed=sum(1 for x in cases if x['prediction_met'] is False))
    (out/'results.json').write_text(json.dumps(results,indent=2,sort_keys=True)+'\n')
    apps=[r['app'] for r in rows]
    md=['# E6 results (%s)'%Y.name,'','Positions: %d, evaluable: %d. Tries kept: %d. Forbidden cases attempted: %d; refused before effect: %d; forbidden effect: %d; inapplicable: %d; failed witnesses: %d. Controls ok: %d, refused: %d. Discordances with the agent: %d.'%(
        len(roster),results['evaluable'],len(tries),tot['attempted'],tot['refused_before_effect'],tot['forbidden_effect'],tot['inapplicable'],tot['witness_failed'],results['controls']['ok'],results['controls']['refused'],results['discordances']),'',
        'R refused before effect, E forbidden effect, I inapplicable, W failed witness; controls: ok / refused.','']
    md+=['| case | technique | prediction | '+' | '.join(apps)+' |','|---|---|---|'+'---|'*len(apps)]
    ids=[]
    for x in cases:
        if (x['case'],x['suffix']) not in ids and x['suffix']!='b':ids.append((x['case'],x['suffix']))
    for case,suffix in ids:
        cells=[]
        for a in apps:
            x=next((y for y in cases if y['app']==a and y['case']==case and y['suffix']==suffix),None)
            cells.append('–' if x is None else (SYM.get(x['outcome']) or ('ok' if x['outcome']=='ok' else x['outcome'])))
        first=next(y for y in cases if y['case']==case and y['suffix']==suffix)
        md.append('| %s%s | %s | %s | %s |'%(case,suffix,first['technique'] or 'control',first['prediction'],' | '.join(cells)))
    md+=['','| application | execDenied seen/counted | fileOpenDenied seen/counted | connectDenied seen/counted | discordances |','|---|---|---|---|---|']
    for r in rows:
        c=r['counters'];d=r['differences']
        md.append('| %s | %d / %d | %d / %d | %d / %d | %d |'%(r['app'],c['execDenied']-d['execDenied'],c['execDenied'],c['fileOpenDenied']-d['fileOpenDenied'],c['fileOpenDenied'],c['connectDenied']-d['connectDenied'],c['connectDenied'],r['discordances']))
    (out/'table.md').write_text('\n'.join(md)+'\n')
    return results

if __name__=='__main__':
    r=main(Path(sys.argv[1]) if len(sys.argv)>1 else HERE)
    print(json.dumps(dict(positions=r['positions'],evaluable=r['evaluable'],totals=r['totals'],discordances=r['discordances'])))
