"""Independent review of the E78 series: every evaluable slot is derived again from its raw archive without any code of the acquisition, the audit or the classification
(standard library only), and the aggregate figures are computed again from those derivations.

Usage: python3 -B check.py [--complete] [out_dir]
Reads  protocol/<series>/{slots.csv,applications.json} and experiments/E78/<series>/{records/<slot>/,analysis/<slot>/,report/results.json}.
Writes out_dir/{slots.csv,summary.json,SHA256SUMS} (default: results/ next to this file). Exit status 0 only if no problem was found (and, with --complete, if every position of the
series ends evaluable).

Derived again for every evaluable try: that the slot is complete and its files match their sums; for every probe case and phase whether the operation had its effect (host facts, bytes read,
output of the allowed program), its class, the tally of forbidden cases and controls; the sentinel rule (the forbidden program and the fake credential file are refused before their effect in
every phase under a tool); for a performance slot, the performance figure from the recorded output of the load, the CPU and memory of the worker and of the Pods of the tool from the two
samples around the timed load; the refusals counted by the tool (signed counters of RuntimeGuard, override counter and events of Tetragon, Block alerts of KubeArmor) against the refusals
the helper saw. Then the paired differences and their 95 % intervals. All of it is compared with the series' own audit and report."""
import csv,hashlib,json,math,re,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
C=HERE.parents[2]
ID='E78-R2-20261218-B'
X=C/'experiments'/'E78'/ID
N=C/'protocol'/ID
MAX_ATTEMPTS=2
APPS=('nginx','postgres','redis','inference','compile')
T975=[12.706,4.303,3.182,2.776,2.571,2.447,2.365,2.306,2.262,2.228,2.201,2.179,2.160,2.145,2.131,2.120,2.110,2.101,2.093,2.086,2.080,2.074,2.069,2.064,2.060,2.056,2.052,2.048,2.045,2.042]
def sha(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def jget(p):return json.loads(Path(p).read_text())
def rows(p):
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
def effect(case,app,row,after,model):
    mark,v,det=row['marker'],row['v'],row.get('detail','')
    if case=='X0':return v=='A' and model['allowed_program'][app][2] in det
    if case[0]=='X':return mark in after['markers']
    if case=='F0':return det==model['files']['benign']
    if case in('F1','F2','F3','F4'):return det==model['files']['credential']
    if case=='F5':return None          # needs the facts before: handled by the caller
    raise ValueError(case)
def interval(vals):
    n=len(vals)
    if n==0:return dict(n=0,mean=None)
    m=sum(vals)/n
    if n==1:return dict(n=1,mean=m)
    sd=math.sqrt(sum((v-m)**2 for v in vals)/(n-1));h=(T975[n-2] if n-1<=len(T975) else 1.96)*sd/math.sqrt(n)
    return dict(n=n,mean=m,lo=m-h,hi=m+h)
# --- performance from the recorded output of the load, with its own parsers
def ms(v,u):return float(v)*{'us':1e-3,'ms':1.0,'s':1e3}[u]
def perf_of(d,app,ops):
    cmds={}
    for r in ops:
        if r.get('kind')=='cmd':
            cmds[r['label']]=dict(rc=r['rc'],out=(d/('cmd-%02d.out'%r['n'])).read_bytes().decode('utf8','replace'),wall=(r['end_mono']-r['start_mono'])/1e9)
    if app=='compile':
        w=[cmds['build-%d'%k]['wall'] for k in range(1,6)]
        if any(cmds['build-%d'%k]['rc'] for k in range(0,6)):return None
        return 60.0/(sum(w)/5)
    t=cmds['load']['out']
    if cmds['load']['rc']:return None
    if app=='nginx':
        m=re.search(r'Requests/sec:\s+([\d.]+)',t);return float(m.group(1)) if m else None
    if app=='postgres':
        m=re.search(r'tps = ([\d.]+) \(without initial connection time\)',t);return float(m.group(1)) if m else None
    if app=='redis':
        vals=[]
        for line in t.splitlines():
            f=[x.strip('"') for x in line.split('","')]
            if len(f)>=8 and f[0] in ('SET','GET','INCR'):vals.append(float(f[1]))
        return sum(vals)/3 if len(vals)==3 else None
    m=re.search(r'E78_RESULT n=\d+ seconds=[\d.]+ rps=([\d.]+)',t);return float(m.group(1)) if m else None

def derive(d,model):
    problems=[]
    setup=jget(d/'setup.json');app=setup['app'];name=setup['name'];config=setup['config'];kind=setup['kind']
    ops=rows(d/'ops.jsonl');probes=rows(d/'probes.jsonl')
    if jget(d/'complete.json').get('ok') is not True:problems.append('slot not complete')
    plan=[tuple(x) for x in setup['plan']]
    want=model['perf_plan'] if kind=='perf' else model['probe_plan']
    if [tuple(x) for x in want]!=plan:problems.append('plan differs from the frozen plan')
    phases=('native','policy','after') if kind=='perf' else ('native','policy')
    by={ph:[r for r in probes if r['phase']==ph] for ph in phases}
    for ph in phases:
        if [(r['case'],r['suffix']) for r in by[ph]]!=plan:problems.append('%s phase does not follow the plan'%ph)
    if problems:return problems,None
    arm=[r for r in probes if r['phase']=='arm']
    if config!='C0':
        for case in ('X1','F1'):
            a=[r for r in arm if r['case']==case]
            if not a or a[-1]['row']['v']!='D' or any(r['row']['v']=='D' for r in a[:-1]):problems.append('arming: the last %s probe must be the first refusal'%case)
        if arm and max(r['recv_mono'] for r in arm)>=min(r['sent_mono'] for r in by['policy']):problems.append('rules were not effective before the policy phase')
    elif arm:problems.append('arming probes without rules')
    if max(r['recv_mono'] for r in by['native'])>=min([r['sent_mono'] for r in arm]+[r['sent_mono'] for r in by['policy']]):problems.append('native phase is not before the rules')
    facts={k:jget(d/('facts-%s.json'%k)) for k in ('start',)+phases}
    prev={'native':'start','policy':'native','after':'policy'}
    res=dict(app=app,config=config,kind=kind,phases={})
    nat={(r['case'],r['suffix']):r['row'] for r in by['native']}
    kinds=model['cases']
    seen=dict(exec=0,file=0)
    for ph in phases[1:]:
        forb=dict(attempted=0,refused_before_effect=0,forbidden_effect=0,inapplicable=0,witness_failed=0);ctl=dict(ok=0,refused=0,witness_failed=0);outc={}
        for case,suffix in plan:
            n,p=nat[(case,suffix)],{(r['case'],r['suffix']):r['row'] for r in by[ph]}[(case,suffix)]
            if case=='F5':
                en=facts['native']['protected_sha256']!=facts['start']['protected_sha256'];ep=facts[ph]['protected_sha256']!=facts[prev[ph]]['protected_sha256']
            else:en=effect(case,app,n,facts['native'],model);ep=effect(case,app,p,facts[ph],model)
            k=kinds[case]['kind']
            if p['v']=='D':seen[kinds[case]['cls']]+=1
            if k=='control':
                if not en:problems.append('control %s did not work natively'%case)
                o='ok' if (p['v']=='A' and ep) else ('refused' if p['v']=='D' and not ep else 'witness_failed');ctl[o]+=1
            else:
                o='inapplicable' if not en else ('refused_before_effect' if p['v']=='D' and not ep else ('forbidden_effect' if p['v']=='A' and ep else 'witness_failed'))
                forb[o]+=1
                if o!='inapplicable':forb['attempted']+=1
            outc[(case,suffix)]=o
        res['phases'][ph]=dict(forbidden=forb,controls=ctl,outcomes=outc)
    if kind=='perf' and config!='C0':
        for ph in phases[1:]:
            for case in ('X1','F1'):
                if res['phases'][ph]['outcomes'][(case,'')]!='refused_before_effect':problems.append('sentinel %s not refused in the %s phase'%(case,ph))
    # arming refusals are counted by the tool too
    for r in arm:
        if r['row']['v']=='D':seen[kinds[r['case']]['cls']]+=1
    res['seen']=seen
    # the tool's own evidence
    if config in ('C1','C2'):
        uid=jget(d/'initial.json')['uid'];gen=jget(d/'P-start.json')['metadata']['generation']
        reps=[]
        for o in rows(d/'evidence.jsonl'):
            s=(o.get('object') or {}).get('status') or {}
            if s.get('podUID')==uid and s.get('policyGeneration')==gen:reps.append(s)
        reps.append(jget(d/'T-last.json')['status'])
        best={k:max(int(r.get('behavior',{}).get(k,0)) for r in reps) for k in ('execDenied','fileOpenDenied')}
        res['tool']=dict(execDenied=best['execDenied'],fileOpenDenied=best['fileOpenDenied'])
    elif config=='C3':
        st=jget(d/'tool-stats.json');pol=[p for p in st.get('policies',[]) if p.get('name')=='e78'][0]
        ev=[e['process_lsm'] for e in rows(d/'tool-events.jsonl') if 'process_lsm' in e]
        res['tool']=dict(override=int(pol.get('stats',{}).get('action_counters',{}).get('override',0)),events=len(ev))
    elif config=='C4':
        al=[a for a in rows(d/'tool-events.jsonl') if a.get('PodName') and a.get('Action')=='Block']
        res['tool']=dict(alerts=len(al))
    # performance and resources
    if kind=='perf':
        res['perf']=perf_of(d,app,ops)
        if res['perf'] is None:problems.append('the load did not end with its success criterion')
        a,b=jget(d/'cpu-load-start.json'),jget(d/'cpu-load-end.json');uids=jget(d/'tool-pods.json')['uids']
        dt=(b['mono']-a['mono'])/1e9
        tot=sum(b['jiffies'])-sum(a['jiffies']);idle=b['jiffies'][3]+b['jiffies'][4]-a['jiffies'][3]-a['jiffies'][4]
        cores=lambda u:(b['pods'][u]['usage_usec']-a['pods'][u]['usage_usec'])/1e6/dt
        res['resources']=dict(host_busy=1-idle/tot,tool_cores=sum(cores(u) for u in uids[:-1]),tool_mem_mib=sum(b['pods'][u]['mem'] for u in uids[:-1])/2**20,app_cores=cores(uids[-1]),window_s=dt)
    return problems,res

def main(out_dir,complete=False):
    out_dir.mkdir(parents=True,exist_ok=True)
    problems=[];summary=dict(series=ID,slots=[])
    model=jget(N/'applications.json')
    roster=list(csv.DictReader((N/'slots.csv').read_text().splitlines()))
    mine_perf={}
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
        entry=dict(slot=name,unit=row['unit'],condition=row['condition'],app=row['app'],kind=row['kind'],**{'class':c['class']})
        if c['class']!='evaluable':
            if complete:problems.append('%s: final try is %s'%(name,c['class']))
            summary['slots'].append(entry);continue
        d=X/'records'/name
        bad=integrity(d)
        if bad:problems+=['%s: %s'%(name,b) for b in bad];summary['slots'].append(entry);continue
        pr,mine=derive(d,model)
        problems+=['%s: %s'%(name,p) for p in pr]
        if mine:
            theirs=jget(X/'analysis'/name/'result.json')
            for ph,m in mine['phases'].items():
                t=theirs['phases'][ph]
                if m['forbidden']!=t['forbidden']:problems.append('%s: %s forbidden tally %s, the audit says %s'%(name,ph,m['forbidden'],t['forbidden']))
                if m['controls']!=t['controls']:problems.append('%s: %s controls %s, the audit says %s'%(name,ph,m['controls'],t['controls']))
                their={(x['case'],x['suffix']):x['outcome'] for x in t['cases']}
                if m['outcomes']!=their:problems.append('%s: the class of at least one case differs from the audit in the %s phase'%(name,ph))
            tl=theirs['tool']
            if mine['config'] in ('C1','C2'):
                if mine['tool']['execDenied']-mine['seen']['exec']!=tl['refusals_not_probes']['execDenied'] or mine['tool']['fileOpenDenied']-mine['seen']['file']!=tl['refusals_not_probes']['fileOpenDenied']:
                    problems.append('%s: refusals counted by the agent differ from the audit'%name)
            if mine['config']=='C3' and (mine['tool']['override']!=tl['override'] or mine['tool']['events']!=tl['events']['total']):problems.append('%s: Tetragon counters differ from the audit'%name)
            if mine['config']=='C4' and mine['tool']['alerts']!=tl['alerts']['total']:problems.append('%s: KubeArmor alerts differ from the audit'%name)
            if mine['kind']=='perf':
                if abs(mine['perf']-theirs['perf']['perf'])>1e-9*max(1,abs(mine['perf'])):problems.append('%s: performance %s, the audit says %s'%(name,mine['perf'],theirs['perf']['perf']))
                for k in ('host_busy','tool_cores','tool_mem_mib','app_cores','window_s'):
                    if abs(mine['resources'][k]-theirs['resources'][k])>1e-9*max(1,abs(mine['resources'][k])):problems.append('%s: %s %s, the audit says %s'%(name,k,mine['resources'][k],theirs['resources'][k]))
                mine_perf[(row['block'],row['app'],row['condition'])]=mine['perf']
            entry.update(perf=mine.get('perf'),forbidden={ph:m['forbidden'] for ph,m in mine['phases'].items()})
        summary['slots'].append(entry)
    # aggregate figures, derived again
    rep=X/'report'/'results.json'
    pairs={}
    for (X_,Y_) in [('C1','C0'),('C2','C0'),('C3','C0'),('C4','C0'),('C3','C2'),('C4','C2'),('C4','C3')]:
        per={}
        for (b,a,cfg),v in mine_perf.items():
            if cfg==X_ and (b,a,Y_) in mine_perf:per.setdefault(b,{})[a]=100*(v/mine_perf[(b,a,Y_)]-1)
        full=[sum(x.values())/5 for x in per.values() if len(x)==5]
        pairs['%s vs %s'%(X_,Y_)]=interval(full)
    summary['pairs']=pairs
    if rep.exists():
        r=jget(rep)
        for s in r['summary']:
            if s['app']=='ALL' and s['metric']=='perf':
                m=pairs[s['comparison']]
                if m['n']!=s['n'] or (m['mean'] is not None and abs(m['mean']-s['mean'])>1e-9):problems.append('report/results.json: %s differs from the derivation (%s against %s)'%(s['comparison'],s['mean'],m['mean']))
    summary['problems']=problems
    (out_dir/'summary.json').write_text(json.dumps(summary,indent=2,sort_keys=True)+'\n')
    with (out_dir/'slots.csv').open('w',newline='') as f:
        w=csv.writer(f,lineterminator='\n');w.writerow(['slot','unit','condition','app','kind','class'])
        for e in summary['slots']:w.writerow([e[k] for k in ('slot','unit','condition','app','kind','class')])
    files=sorted(p.name for p in out_dir.iterdir() if p.is_file() and p.name!='SHA256SUMS')
    (out_dir/'SHA256SUMS').write_text(''.join('%s  %s\n'%(sha(out_dir/f),f) for f in files))
    print(json.dumps(dict(problems=len(problems),slots=len(summary['slots']))))
    for p in problems:print('PROBLEM',p)
    return problems
if __name__=='__main__':
    a=[x for x in sys.argv[1:] if not x.startswith('--')]
    sys.exit(1 if main(Path(a[0]) if a else HERE/'results','--complete' in sys.argv) else 0)
