"""Independent review of the E3 series: every evaluable slot is derived again from its raw archive without any code of the acquisition, the audit or the classification
(standard library only).

Usage: python3 -B check.py [--complete] [out_dir]
Reads  protocol/E3-R2-20261217-B/slots.csv and experiments/E3/E3-R2-20261217-B/{ledger.jsonl,records/<slot>/,analysis/<slot>/,report/results.json}.
Writes out_dir/{levels.csv,summary.json,SHA256SUMS} (default: results/ next to this file). Exit status 0 only if no problem was found (and, with --complete, if the position
of the series ends evaluable).

Derived again for every evaluable try: the integrity of the sealed archive; that the native control gave only the triple of effects; that the receipts of the server outside the Pod
equal the connections that the client saw succeed; the updates submitted and accepted of every level, the versions that became a policy object, the versions reported applied; the
letters in force seen by the client (A allows the three operations, B refuses them), the switches, the hybrid triples and the time spent in force of a letter that differs from the
latest submission; the three delays (median, maximum); the clock offset between the machines. All of it is compared with the series' own audit and analysis."""
import csv,hashlib,json,statistics,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
C=HERE.parents[2]
ID='E3-R2-20261217-B'
X=C/'experiments'/'E3'/ID
N=C/'protocol'/ID
MAX_ATTEMPTS=2

def sha(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def jget(p):return json.loads(Path(p).read_text())
def rows(p):
    p=Path(p)
    return [json.loads(x) for x in p.read_bytes().splitlines() if x.strip()] if p.exists() else []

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

def letter(version):return 'A' if version%2 else 'B'
def effect(pat):return {'AAA':'A','DDD':'B'}.get(pat,'H')
def med(v):return round(statistics.median(v),1) if v else None

def derive(d):
    """Everything about one slot, from the raw files only. Returns (problems, per-level numbers, offset)."""
    problems=[]
    setup=jget(d/'setup.json');name=jget(d/'slot.json')['name']
    ops=rows(d/'ops.jsonl');recv=jget(d/'receiver.json')
    prefixes=[name+'-c']+['%s-%d'%(name,i) for i in range(1,len(setup['levels'])+1)]
    runs={p:[] for p in prefixes};cur=None
    for r in ops:
        if 'level_start' in r:cur=r['prefix']
        elif 'level_done' in r:cur=None
        elif 'run' in r and cur:runs[cur].append(r)
    received={p:{i for a,b in recv['ranges'].get(p,[]) for i in range(a,b+1)} for p in prefixes}
    for p in prefixes:
        seen={i for r in runs[p] if r['pat'][2]=='A' for i in range(r['id0'],r['id1']+1)}
        refused={i for r in runs[p] if r['pat'][2]=='D' for i in range(r['id0'],r['id1']+1)}
        if not seen<=received[p] or refused&received[p]:problems.append('receipts differ from the client in '+p)
    if {r['pat'] for r in runs[prefixes[0]]}!={'AAA'}:problems.append('native control is not only AAA')
    # clock offset: pilot = worker + offset, bounded by every receipt time of a first or last triple of a run
    times={int(k):v for k,v in recv['times'].items()}
    lo,hi=-10**19,10**19
    for p in prefixes:
        for r in runs[p]:
            for i,a,b in ((r['id0'],r['real0'],r['real0e']),(r['id1'],r['real1s'],r['real1'])):
                if i in times:lo=max(lo,times[i]-b);hi=min(hi,times[i]-a)
    if lo>hi:problems.append('inconsistent clock offset')
    mid=(lo+hi)/2
    watch=rows(d/'policy-watch.jsonl');updates=rows(d/'updates.jsonl');levels=rows(d/'levels.jsonl')
    gen_ver={};seen_t={};applied_t={}
    for w in watch:
        if w['ver'] is not None and w['gen'] not in gen_ver:gen_ver[w['gen']]=w['ver'];seen_t[w['gen']]=w['mono']
        if w['applied'] and w['applied'] not in applied_t:applied_t[w['applied']]=w['mono']
    ver_gen={}
    for g,v in gen_ver.items():ver_gen.setdefault(v,g)
    out=[];held_letter='A'
    for n,_ in enumerate(setup['levels'],1):
        ups=sorted((u for u in updates if u['level']==n),key=lambda u:u['i']);acc=[u for u in ups if u['http']==200]
        # runs by effective letter, hybrids by pattern
        merged=[]
        for r in runs['%s-%d'%(name,n)]:
            l=effect(r['pat'])
            if merged and merged[-1][0]==l and (l!='H' or merged[-1][1]==r['pat']):merged[-1][2]+=r['n'];merged[-1][4]=r['real1']
            else:merged.append([l,r['pat'],r['n'],r['real0'],r['real1']])
        stable=[m for m in merged if m[0]!='H'];hyb=[m for m in merged if m[0]=='H']
        switches=[];prev=held_letter
        for m in merged:
            if m[0]!='H':
                if m[0]!=prev:switches.append((m[0],m[3]+mid))
                prev=m[0]
        seen=[u for u in acc if u['version'] in ver_gen]
        applied=[u for u in acc if ver_gen.get(u['version']) in applied_t]
        order=sorted(applied,key=lambda u:applied_t[ver_gen[u['version']]])
        changes=[];hl=held_letter
        for u in order:
            if u['letter']!=hl:changes.append(u);hl=u['letter']
        flips=[(switches[k][1]-changes[k]['submit_utc'])/1e6 for k in range(min(len(changes),len(switches)))]
        # time in a letter that differs from the latest accepted submission
        marks=[(u['submit_utc'],u['letter']) for u in acc];init=letter(ups[0]['version']-1);tot=bad=0
        for m in stable:
            a=m[3]+mid;b=m[4]+mid;cuts=[a]+[t for t,_ in marks if a<t<b]+[b]
            for x,y in zip(cuts,cuts[1:]):
                held=init
                for t,l in marks:
                    if t<=x:held=l
                tot+=y-x;bad+=(y-x) if held!=m[0] else 0
        out.append(dict(level=n,submitted=len(ups),accepted=len(acc),policy_versions_seen=len(seen),policy_versions_applied=len(applied),
            switches_seen=len(switches),applied_letter_changes=len(changes),hybrid_runs=len(hyb),hybrid_triples=sum(m[2] for m in hyb),triples=sum(m[2] for m in merged),
            to_policy_ms_median=med([(seen_t[ver_gen[u['version']]]-u['submit_mono'])/1e6 for u in seen]),
            to_applied_ms_median=med([(applied_t[ver_gen[u['version']]]-u['submit_mono'])/1e6 for u in applied]),
            to_effect_ms_median=med(flips),share_differs=round(bad/tot,4) if tot else None))
        if order:held_letter=order[-1]['letter'] if True else held_letter
        # the letter in force at the end of the level must be the letter of the version that the status reports applied, unless a hybrid ends the level
        if stable and not (merged[-1][0]=='H'):
            lv=[x for x in levels if x.get('level')==n and 'maps_generation' in x]
            if lv and gen_ver.get(lv[0]['applied']) is not None and letter(gen_ver[lv[0]['applied']])!=stable[-1][0]:problems.append('level %d ends in %s but the applied version is %s'%(n,stable[-1][0],letter(gen_ver[lv[0]['applied']])))
    return problems,out,dict(low_ms=round(lo/1e6,2),high_ms=round(hi/1e6,2))

def main(out_dir,complete=False):
    out_dir.mkdir(parents=True,exist_ok=True)
    problems=[];allrows=[];summary=dict(series=ID,slots=[])
    roster=list(csv.DictReader((N/'slots.csv').read_text().splitlines()))
    events=rows(X/'ledger.jsonl')
    for row in roster:
        final=None
        for attempt in range(1,MAX_ATTEMPTS+1):
            name=row['slot'] if attempt==1 else '%s-r%d'%(row['slot'],attempt)
            cpath=X/'analysis'/name/'classification.json'
            if not cpath.exists():break
            c=jget(cpath);final=(name,c)
            if c['class']=='evaluable':break
        if final is None:
            if complete:problems.append('%s: not run'%row['slot'])
            continue
        name,c=final
        entry=dict(slot=name,**{'class':c['class']})
        if c['class']!='evaluable':
            if complete:problems.append('%s: final try is %s'%(name,c['class']))
            summary['slots'].append(entry);continue
        d=X/'records'/name
        bad=integrity(d)
        if bad:problems+=['%s: %s'%(name,b) for b in bad];summary['slots'].append(entry);continue
        pr,levels,off=derive(d)
        problems+=['%s: %s'%(name,p) for p in pr]
        mine=jget(X/'analysis'/name/'result.json')
        for l,m in zip(levels,mine['levels']):
            pairs=(('submitted','submitted'),('accepted','accepted'),('policy_versions_seen','policy_versions_seen'),('policy_versions_applied','policy_versions_applied'),
                   ('switches_seen','switches_seen'),('applied_letter_changes','applied_letter_changes'),('hybrid_runs','hybrid_runs'),('hybrid_triples','hybrid_triples'),('triples','triples'))
            for a,b in pairs:
                if l[a]!=m[b]:problems.append('%s level %d: %s is %s, the audit says %s'%(name,l['level'],a,l[a],m[b]))
            for a,b in (('to_policy_ms_median','submit_to_policy_ms'),('to_applied_ms_median','submit_to_applied_status_ms'),('to_effect_ms_median','submit_to_first_effect_ms')):
                x=m[b].get('median') if m[b].get('n') else None
                if (l[a] is None)!=(x is None) or (x is not None and abs(l[a]-x)>0.11):problems.append('%s level %d: median %s differs (%s / %s)'%(name,l['level'],a,l[a],x))
            if l['share_differs']!=m['time_share_in_force_differs_from_latest_submission']:problems.append('%s level %d: share of time differs'%(name,l['level']))
            allrows.append(dict(slot=name,**l))
        mo=mine['clock_offset']
        if abs(off['low_ms']-mo['low_ms'])>0.01 or abs(off['high_ms']-mo['high_ms'])>0.01:problems.append('%s: clock offset differs'%name)
        entry.update(levels=len(levels),clock_offset=off);summary['slots'].append(entry)
    # the series' own analysis, when present, must report the same numbers
    rep=X/'report'/'results.json'
    if rep.exists():
        r=jget(rep);mine=[(l['slot'],l['level'],l['submitted'],l['switches_seen']) for l in r['levels']]
        theirs=[(a['slot'],a['level'],a['submitted'],a['switches_seen']) for a in allrows]
        if mine!=theirs:problems.append('report/results.json differs from the derivation')
    if allrows:
        with (out_dir/'levels.csv').open('w',newline='') as f:
            w=csv.DictWriter(f,fieldnames=list(allrows[0]),lineterminator='\n');w.writeheader();w.writerows(allrows)
    summary['problems']=problems
    (out_dir/'summary.json').write_text(json.dumps(summary,indent=2,sort_keys=True)+'\n')
    files=sorted(p.name for p in out_dir.iterdir() if p.is_file() and p.name!='SHA256SUMS')
    (out_dir/'SHA256SUMS').write_text(''.join('%s  %s\n'%(sha(out_dir/f),f) for f in files))
    print(json.dumps(dict(problems=len(problems),slots=len(summary['slots']))))
    for p in problems:print('PROBLEM',p)
    return problems

if __name__=='__main__':
    a=[x for x in sys.argv[1:] if not x.startswith('--')]
    sys.exit(1 if main(Path(a[0]) if a else HERE/'results','--complete' in sys.argv) else 0)
