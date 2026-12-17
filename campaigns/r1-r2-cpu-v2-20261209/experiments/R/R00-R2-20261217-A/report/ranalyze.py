"""R aggregate analysis. Stdlib only, read-only on the acquisition, deterministic.

Usage: python3 -B ranalyze.py [out_dir]
Reads  protocol/R00-R2-20261217-A/slots.csv (positions of the first BLOCKS blocks only: amendment 1 reduced the series from 240 slots in
       20 blocks to the first 4 blocks, R-001..R-048; anything recorded for a later block is listed under out_of_scope and never summarised)
       and, for every try of a position,
       experiments/R/R00-R2-20261217-A/analysis/<slot>/{classification,result}.json (a retry is `<slot>-r2`).
Writes slots.csv (one row per try), conditions.csv, pairs.csv, results.json, table.md in out_dir (default: report/ next to this file).

Every delay is an interval [lower, upper] in milliseconds on the pilot clock, counted from the request. Summaries therefore give the
minimum, median, 95th percentile (nearest rank) and maximum of the lower bounds and of the upper bounds separately; a point estimate
would hide the width of the bracket. With four observations per arm and condition the results are descriptive: every observation is
listed, nothing is extrapolated and no confidence interval is computed. Baseline against revision is compared inside a block (the 12
positions of a block hold each pair (arm, condition) once): pairs.csv gives, for each block, the two intervals and the difference of their
midpoints; the summary gives the minimum, median and maximum of those four differences and the number of blocks in which the two
intervals are disjoint, because an ordering statement needs disjoint intervals."""
import csv,json,statistics,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import rderive
Y=HERE.parent
C=Y.parents[2]
N=C/'protocol'/Y.name
ANALYSIS=Y/'analysis'
ARMS=('baseline','revision')
CONDITIONS=('poll-500','poll-1000','poll-2000','poll-5000','poll-10000','watch-10000')
# indicator -> (key in delays_ms for the arm). The baseline closes the revocation by deleting map keys (map_end), the revision with RevokeCgroup (revoke_end).
INDICATORS=dict(observed=dict(baseline='observed',revision='observed'),
                revoke_end=dict(baseline='map_end',revision='revoke_end'),
                first_denied=dict(baseline='first_denied',revision='first_denied'),
                last_success=dict(baseline='last_success',revision='last_success'),
                evidence_published=None,evidence_verified=None)   # the last two come from the raw archive (rderive.py), not from result.json
MAX_ATTEMPTS=2
BLOCKS=4      # amendment 1: blocks B-01..B-04 (R-001..R-048)

def j(path):return json.loads(Path(path).read_text())
def pct(values,p):
    s=sorted(values)
    if not s:return None
    k=max(1,-(-len(s)*p//100))   # nearest rank
    return s[int(k)-1]
def summary(values):
    if not values:return dict(n=0)
    return dict(n=len(values),min=min(values),median=statistics.median(values),p95=pct(values,95),max=max(values))
def name(row,attempt):return row['slot'] if attempt==1 else '%s-r%d'%(row['slot'],attempt)

def load():
    full=list(csv.DictReader((N/'slots.csv').open()))
    roster=[r for r in full if int(r['block'])<=BLOCKS]
    tries=[]        # one record per try
    positions=[]    # one record per position: the roster row and its tries
    for row in roster:
        mine=[]
        for attempt in range(1,MAX_ATTEMPTS+1):
            n=name(row,attempt)
            cf=ANALYSIS/n/'classification.json'
            if not cf.is_file():break
            c=j(cf)
            rec=dict(slot=n,position=row['slot'],block=int(row['block']),attempt=attempt,version=row['version'],condition=row['condition'],
                     cls=c['class'],reason=c['reason'],error=c.get('error') or '',outcome='',stage_via='',post_denied=None,straddling=None,width_ms=None,delays={})
            rf=ANALYSIS/n/'result.json'
            if c['class']=='evaluable' and rf.is_file():
                r=j(rf)
                rec.update(outcome=r['outcome'],stage_via=r.get('stage_via') or '',post_denied=r['post_denied'],straddling=r['straddling_attempts'],
                           width_ms=round(r['widths_ns']/1e6,3))
                for ind,keys in INDICATORS.items():
                    if keys is None:continue
                    d=r['delays_ms'].get(keys[row['version']])
                    if d:rec['delays'][ind]=tuple(d)
                raw=Y/'records'/n
                if raw.is_dir():
                    ev=rderive.stages(raw)
                    rec['evidence_seq']=ev.get('seq')
                    rec['evidence_valid']=ev.get('verdict_valid')
                    rec['evidence_authorized_and_compliant']=ev.get('verdict_authorized_and_compliant')
                    for ind,key in (('evidence_published','published'),('evidence_verified','verified')):
                        if key in ev:rec['delays'][ind]=tuple(ev[key])
            mine.append(rec);tries.append(rec)
            if rec['cls']=='evaluable':break
        positions.append(dict(row=row,tries=mine))
    return roster,positions,tries

def out_of_scope():
    """Slots with recorded data that belong to a block after BLOCKS (kept apart, never summarised)."""
    later={r['slot'] for r in csv.DictReader((N/'slots.csv').open()) if int(r['block'])>BLOCKS}
    names=set()
    for base in (ANALYSIS,Y/'records',Y/'calibration'):
        if base.is_dir():names|={d.name for d in base.iterdir() if d.name.split('-r')[0] in later}
    return sorted(names)

def final(pos):return pos['tries'][-1] if pos['tries'] else None

def condition_table(positions,tries):
    out=[]
    for arm in ARMS:
        for cond in CONDITIONS:
            ps=[p for p in positions if p['row']['version']==arm and p['row']['condition']==cond]
            ts=[t for p in ps for t in p['tries']]
            fin=[final(p) for p in ps if p['tries']]
            ev=[f for f in fin if f['cls']=='evaluable']
            row=dict(version=arm,condition=cond,planned=len(ps),started=len(fin),evaluable=len(ev),tries=len(ts),
                     non_evaluable_tries=sum(1 for t in ts if t['cls']=='non_evaluable'),suspended_tries=sum(1 for t in ts if t['cls']=='suspended'),
                     anomaly=sum(1 for t in ts if t['cls'] in ('anomaly','unclassified')),
                     denied=sum(1 for f in ev if f['outcome']=='denied'),no_denial=sum(1 for f in ev if f['outcome']=='no_denial'),
                     no_revoked_evidence=sum(1 for f in ev if 'evidence_published' not in f['delays'] and f['outcome']=='denied'),
                     straddling_max=max([f['straddling'] for f in ev],default=None),width_ms_max=max([f['width_ms'] for f in ev],default=None))
            for ind in INDICATORS:
                lo=[f['delays'][ind][0] for f in ev if ind in f['delays']]
                hi=[f['delays'][ind][1] for f in ev if ind in f['delays']]
                row[ind]=dict(lower=summary(lo),upper=summary(hi))
            poll=int(cond.split('-')[1]) if cond.startswith('poll') else None
            if poll is not None:
                ob=[f['delays']['observed'] for f in ev if 'observed' in f['delays']]
                row['observed_within_poll']=dict(poll_ms=poll,n=len(ob),upper_le_poll=sum(1 for lo,hi in ob if hi<=poll),upper_le_poll_plus_100=sum(1 for lo,hi in ob if hi<=poll+100))
            out.append(row)
    return out

def mid(d):return (d[0]+d[1])/2
def contrasts(positions):
    """Block by block: revision against baseline for each condition and indicator. Differences are of interval midpoints."""
    by={}
    for p in positions:
        f=final(p)
        if f and f['cls']=='evaluable':by[(p['row']['block'],p['row']['version'],p['row']['condition'])]=f
    out=[];pairs=[]
    for cond in CONDITIONS:
        blocks=sorted({b for (b,v,c) in by if c==cond})
        for ind in ('observed','revoke_end','first_denied','evidence_published','evidence_verified'):
            diffs=[];disjoint=0;rev_after=0
            for b in blocks:
                x=by.get((b,'baseline',cond));y=by.get((b,'revision',cond))
                if not x or not y or ind not in x['delays'] or ind not in y['delays']:continue
                dx,dy=x['delays'][ind],y['delays'][ind]
                diffs.append(mid(dy)-mid(dx))
                sep='revision_later' if dy[0]>dx[1] else ('revision_earlier' if dy[1]<dx[0] else 'overlap')
                if sep!='overlap':disjoint+=1
                if sep=='revision_later':rev_after+=1
                pairs.append(dict(condition=cond,indicator=ind,block=b,baseline_lower=dx[0],baseline_upper=dx[1],revision_lower=dy[0],revision_upper=dy[1],
                                  midpoint_difference_ms=round(diffs[-1],3),relation=sep))
            out.append(dict(condition=cond,indicator=ind,pairs=len(diffs),diff_min_ms=min(diffs) if diffs else None,
                            diff_median_ms=statistics.median(diffs) if diffs else None,diff_max_ms=max(diffs) if diffs else None,
                            disjoint_pairs=disjoint,revision_later_pairs=rev_after,
                            revision_greater=sum(1 for d in diffs if d>0),revision_smaller=sum(1 for d in diffs if d<0)))
    return out,pairs

def watch_vs_poll(positions):
    """Per arm, the 10 s watch condition against the 10 s polling condition (same fallback interval) on the observation delay."""
    out=[]
    for arm in ARMS:
        vals={}
        for cond in ('poll-10000','watch-10000'):
            vals[cond]=[mid(final(p)['delays']['observed']) for p in positions
                        if p['row']['version']==arm and p['row']['condition']==cond and p['tries'] and final(p)['cls']=='evaluable' and 'observed' in final(p)['delays']]
        out.append(dict(version=arm,poll_10000=summary(vals['poll-10000']),watch_10000=summary(vals['watch-10000']),
                        median_diff_ms=(statistics.median(vals['watch-10000'])-statistics.median(vals['poll-10000'])) if vals['poll-10000'] and vals['watch-10000'] else None))
    return out

def fmt(x):
    return '' if x is None else ('%.1f'%x if isinstance(x,float) else str(x))

def write(out,roster,positions,tries):
    out.mkdir(parents=True,exist_ok=True)
    cond=condition_table(positions,tries)
    con,pairs=contrasts(positions)
    wp=watch_vs_poll(positions)
    # slots.csv: one row per try
    fields=['slot','position','block','attempt','version','condition','cls','reason','outcome','stage_via','post_denied','straddling','width_ms',
            'observed_lo','observed_hi','revoke_end_lo','revoke_end_hi','first_denied_lo','first_denied_hi','last_success_lo','last_success_hi','evidence_seq','evidence_published_lo','evidence_published_hi','evidence_verified_lo','evidence_verified_hi','evidence_valid','evidence_authorized_and_compliant','final','error']
    finals={id(final(p)) for p in positions if p['tries']}
    with (out/'slots.csv').open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=fields,lineterminator='\n');w.writeheader()
        for t in tries:
            row={k:t.get(k) for k in fields if k in t}
            row.update(evidence_seq=t.get('evidence_seq'),evidence_valid=t.get('evidence_valid'),evidence_authorized_and_compliant=t.get('evidence_authorized_and_compliant'))
            row['final']=int(id(t) in finals)
            for ind in INDICATORS:
                d=t['delays'].get(ind);row[ind+'_lo']=d[0] if d else '';row[ind+'_hi']=d[1] if d else ''
            row['error']=t['error'][:120]
            w.writerow({k:row.get(k,'') for k in fields})
    flat=[]
    for r in cond:
        base={k:v for k,v in r.items() if not isinstance(v,dict)}
        for ind in INDICATORS:
            for side in ('lower','upper'):
                s=r[ind][side]
                base.update({f'{ind}_{side}_{k}':s.get(k) for k in ('n','min','median','p95','max')})
        flat.append(base)
    with (out/'conditions.csv').open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=list(flat[0]),lineterminator='\n');w.writeheader();w.writerows(flat)
    with (out/'pairs.csv').open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=['condition','indicator','block','baseline_lower','baseline_upper','revision_lower','revision_upper','midpoint_difference_ms','relation'],lineterminator='\n');w.writeheader();w.writerows(pairs)
    with (out/'contrasts.csv').open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=['condition','indicator','pairs','diff_min_ms','diff_median_ms','diff_max_ms','disjoint_pairs','revision_later_pairs','revision_greater','revision_smaller'],lineterminator='\n');w.writeheader();w.writerows(con)
    planned=len(positions);fin=[final(p) for p in positions if p['tries']]
    totals=dict(planned=planned,started=len(fin),evaluable=sum(1 for f in fin if f['cls']=='evaluable'),tries=len(tries),
                non_evaluable_tries=sum(1 for t in tries if t['cls']=='non_evaluable'),suspended_tries=sum(1 for t in tries if t['cls']=='suspended'),
                anomaly=sum(1 for t in tries if t['cls'] in ('anomaly','unclassified')),
                no_denial=sum(1 for f in fin if f['cls']=='evaluable' and f['outcome']=='no_denial'),
                reasons={k:sum(1 for t in tries if t['reason']==k and t['cls']=='non_evaluable') for k in sorted({t['reason'] for t in tries if t['cls']=='non_evaluable'})})
    (out/'results.json').write_text(json.dumps(dict(totals=totals,conditions=cond,contrasts=con,watch_vs_poll=wp,blocks=BLOCKS,out_of_scope=out_of_scope(),descriptive_only=True),indent=2,sort_keys=True)+'\n')
    lines=['| arm | condition | planned | evaluable | tries | denied | no denial | observed lower med [min, max] | observed upper med [min, max] | first denied lower med | first denied upper med | revoke end upper med | revoked evidence published lower med | published upper med | verified upper med |','|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|']
    for r in cond:
        o=r['observed'];fd=r['first_denied'];re_=r['revoke_end']
        ep=r['evidence_published'];evf=r['evidence_verified']
        lines.append('| %s | %s | %d | %d | %d | %d | %d | %s [%s, %s] | %s [%s, %s] | %s | %s | %s | %s | %s | %s |'%(r['version'],r['condition'],r['planned'],r['evaluable'],r['tries'],r['denied'],r['no_denial'],
            fmt(o['lower'].get('median')),fmt(o['lower'].get('min')),fmt(o['lower'].get('max')),fmt(o['upper'].get('median')),fmt(o['upper'].get('min')),fmt(o['upper'].get('max')),
            fmt(fd['lower'].get('median')),fmt(fd['upper'].get('median')),fmt(re_['upper'].get('median')),
            fmt(ep['lower'].get('median')),fmt(ep['upper'].get('median')),fmt(evf['upper'].get('median'))))
    lines+=['','Delays in milliseconds on the pilot clock, intervals [lower, upper]; medians of each bound. Four observations per arm and condition: descriptive only, no confidence interval.','',
            '| condition | indicator | pairs | revision - baseline, midpoints (ms): min / median / max | disjoint pairs | revision later |','|---|---|---|---|---|---|']
    for r in con:
        lines.append('| %s | %s | %d | %s / %s / %s | %d | %d |'%(r['condition'],r['indicator'],r['pairs'],fmt(r['diff_min_ms']),fmt(r['diff_median_ms']),fmt(r['diff_max_ms']),r['disjoint_pairs'],r['revision_later_pairs']))
    lines+=['','| arm | poll 10 s: n, median observed midpoint | watch with 10 s fallback: n, median | watch - poll (ms) |','|---|---|---|---|']
    for r in wp:
        lines.append('| %s | %d, %s | %d, %s | %s |'%(r['version'],r['poll_10000'].get('n',0),fmt(r['poll_10000'].get('median')),r['watch_10000'].get('n',0),fmt(r['watch_10000'].get('median')),fmt(r['median_diff_ms'])))
    (out/'table.md').write_text('\n'.join(lines)+'\n')
    return totals

def main():
    out=Path(sys.argv[1]) if len(sys.argv)>1 else HERE
    roster,positions,tries=load()
    totals=write(out,roster,positions,tries)
    print(json.dumps(totals,sort_keys=True))
    print((out/'table.md').read_text())

if __name__=='__main__':main()
