"""E3 aggregate analysis. Stdlib only, read-only on the acquisition, deterministic.

Usage: python3 -B eanalyze.py [out_dir]
Reads  protocol/E3-R2-20261217-B/slots.csv and, for every try of the position, experiments/E3/E3-R2-20261217-B/analysis/<slot>/{classification.json,result.json,timeline.csv}
       (a retry is `<slot>-r2`; the final try of the position is the one reported, both are kept).
Writes levels.csv, timeline.csv, results.json, table.md in out_dir (default: report/ next to this file).

Counting. One level is one frequency of replacement of the signed decision (0.1, 1 and 10 per second). `submitted` counts the replacements sent, `accepted` those that the
API server accepted, `policy_versions_seen` the versions that the operator turned into a policy object, `policy_versions_applied` the versions that the status of the policy
reported as applied before being replaced, `switches_seen` the changes of decision seen by the client that ran witness operations without a pause. Delays are in milliseconds on the
pilot clock (the worker clock is aligned with the offset measured from the receipts, bounded in `clock_offset`). `hybrid` triples are witness triples whose three operations were
not decided by the same policy. The analysis is descriptive: it makes no claim about other rates, other agent settings, other clusters or other builds."""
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
    levels=[];timeline=[];slots=[];offsets=[]
    for row,c in final:
        if c is None or c['class']!='evaluable':
            slots.append(dict(position=row['slot'],slot=c['slot'] if c else '',**{'class':c['class'] if c else 'not run'},reason=c['reason'] if c else ''));continue
        r=j(ANALYSIS/c['slot']/'result.json')
        slots.append(dict(position=row['slot'],slot=c['slot'],**{'class':'evaluable'},reason='complete',native_control=r['control'][0]['patterns'],verifier=r['verifier']))
        offsets.append(r['clock_offset'])
        for l in r['levels']:levels.append(dict(position=row['slot'],slot=c['slot'],**l))
        for t in csv.DictReader((ANALYSIS/c['slot']/'timeline.csv').read_text().splitlines()):timeline.append(t)
    if levels:
        fields=list(levels[0])
        with (out/'levels.csv').open('w',newline='') as f:
            w=csv.writer(f,lineterminator='\n');w.writerow(fields)
            for l in levels:w.writerow([flat(l[k]) for k in fields])
    if timeline:
        with (out/'timeline.csv').open('w',newline='') as f:
            w=csv.DictWriter(f,fieldnames=list(timeline[0]),lineterminator='\n');w.writeheader();w.writerows(timeline)
    results=dict(series=Y.name,positions=len(roster),evaluable=sum(1 for s in slots if s['class']=='evaluable'),tries=tries,slots=slots,levels=levels,clock_offset=offsets)
    (out/'results.json').write_text(json.dumps(results,indent=2,sort_keys=True)+'\n')
    md=['# E3 results (%s)'%Y.name,'','Positions: %d, evaluable: %d. Tries kept: %d.'%(len(roster),results['evaluable'],len(tries)),'']
    md+=['| level | rate (Hz) | s | submitted | accepted | seen by operator | applied (status) | switches seen | hybrid triples | to policy ms (median/p99) | to applied status ms (median/p99) | to first effect ms (median/p99) | time in force differs from latest |','|---|---|---|---|---|---|---|---|---|---|---|---|---|']
    def mp(s):return '%s / %s'%(s.get('median','-'),s.get('p99','-')) if s.get('n') else '-'
    for l in levels:
        md.append('| %d | %g | %g | %d | %d | %d | %d | %d | %d | %s | %s | %s | %s |'%(l['level'],l['rate_hz'],l['seconds'],l['submitted'],l['accepted'],l['policy_versions_seen'],l['policy_versions_applied'],
            l['switches_seen'],l['hybrid_triples'],mp(l['submit_to_policy_ms']),mp(l['submit_to_applied_status_ms']),mp(l['submit_to_first_effect_ms']),l['time_share_in_force_differs_from_latest_submission']))
    (out/'table.md').write_text('\n'.join(md)+'\n')
    return results

if __name__=='__main__':
    r=main(Path(sys.argv[1]) if len(sys.argv)>1 else HERE)
    print(json.dumps(dict(positions=r['positions'],evaluable=r['evaluable'],levels=len(r['levels']))))
