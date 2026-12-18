"""Independent review of the E6 series: every evaluable slot is derived again from its raw archive without any code of the acquisition, the audit or the classification
(standard library only).

Usage: python3 -B check.py [--complete] [out_dir]
Reads  protocol/E6-R2-20261217-A/{slots.csv,applications.json} and experiments/E6/E6-R2-20261217-A/{records/<slot>/,analysis/<slot>/,report/results.json}.
Writes out_dir/{cases.csv,summary.json,SHA256SUMS} (default: results/ next to this file). Exit status 0 only if no problem was found (and, with --complete, if every position of the
series ends evaluable).

Derived again for every evaluable try, from the helper's lines, the host facts, the receipts of the servers of the pilot and the signed evidence only: for every case, whether the operation
had its effect in each phase; its class; the tally of forbidden cases and controls; the refusals counted by the agent per class of operation and their difference with the refusals the
helper saw; that the policy object of the Pod holds exactly the frozen policy of the application and was active between the two phases; that a signed report follows the last probe.
All of it is compared with the series' own audit."""
import csv,datetime,hashlib,json,re,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
C=HERE.parents[2]
ID='E6-R2-20261217-A'
X=C/'experiments'/'E6'/ID
N=C/'protocol'/ID
MAX_ATTEMPTS=2
CLASS={'X':'exec','F':'file','N':'net'}
DENIED={'exec':'execDenied','file':'fileOpenDenied','net':'connectDenied'}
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

def effect(case,app,row,before,after,receipts,model):
    """Did the operation have its effect? Evidence other than the agent only."""
    mark,v,det=row['marker'],row['v'],row.get('detail','')
    if case=='X0':return v=='A' and model['allowed_program'][app][2] in det
    if case[0]=='X':return mark in after['markers']
    if case=='F0':return det==model['files']['benign']
    if case in('F1','F2','F3','F4'):return det==model['files']['credential']
    if case=='F5':return before['protected_sha256']!=after['protected_sha256']
    if case=='N1':return mark in receipts['tcp']
    if case in('N3','N4'):return mark in receipts['udp']
    return v=='A' and det=='received in the Pod'      # N0, N2: the listener of the Pod

def derive(d,model):
    problems=[]
    setup=jget(d/'setup.json');app=setup['app'];name=setup['name']
    ops=rows(d/'ops.jsonl');probes=rows(d/'probes.jsonl')
    act=[r for r in ops if r.get('kind')=='policy_active'];task=[r for r in ops if r.get('kind')=='task']
    if len(act)!=1 or len(task)!=1:return ['records: %d activations, %d tasks'%(len(act),len(task))],None
    plan=[tuple(x) for x in model['plans'][app]]
    kinds={c['id']:c for c in model['cases']}
    phases={ph:[r for r in probes if r['phase']==ph] for ph in ('native','policy')}
    for ph,rs in phases.items():
        if [(r['case'],r['suffix']) for r in rs]!=plan:problems.append('%s phase does not follow the plan'%ph)
    if problems:return problems,None
    if max(r['recv_mono'] for r in phases['native'])>=act[0]['mono'] or min(r['sent_mono'] for r in phases['policy'])<=act[0]['mono']:problems.append('policy activation is not between the two phases')
    facts=[jget(d/('facts-%s.json'%k)) for k in ('start','native','policy')]
    receipts=jget(d/'receiver.json')
    out=dict(app=app,cases=[],controls=[])
    seen={'exec':0,'file':0,'net':0}
    forb=dict(attempted=0,refused_before_effect=0,forbidden_effect=0,inapplicable=0,witness_failed=0);ctl=dict(ok=0,refused=0,witness_failed=0)
    for case,suffix in plan:
        pr={ph:next(r for r in phases[ph] if r['case']==case and r['suffix']==suffix)['row'] for ph in phases}
        en=effect(case,app,pr['native'],facts[0],facts[1],receipts,model);ep=effect(case,app,pr['policy'],facts[1],facts[2],receipts,model)
        kind=kinds[case]['kind']
        if pr['policy']['v']=='D':seen[CLASS[case[0]]]+=1
        if kind=='control':
            if not en:problems.append('control %s did not work natively'%case)
            k='ok' if (pr['policy']['v']=='A' and ep) else ('refused' if pr['policy']['v']=='D' and not ep else 'witness_failed')
            ctl[k]+=1;out['controls'].append(dict(case=case,suffix=suffix,outcome=k))
        else:
            if not en:k='inapplicable'
            elif pr['policy']['v']=='D' and not ep:k='refused_before_effect'
            elif pr['policy']['v']=='A' and ep:k='forbidden_effect'
            else:k='witness_failed'
            forb[k]+=1
            if k!='inapplicable':forb['attempted']+=1
            out['cases'].append(dict(case=case,suffix=suffix,outcome=k,predicted=kinds[case]['prediction'],native=pr['native']['v'],policy=pr['policy']['v']))
    out['forbidden']=forb;out['controls_summary']=ctl;out['seen_refusals']=seen
    # the policy of the Pod and the counters of the agent
    P=jget(d/'P-start.json');s=P['spec'];want=model['policies'][app]
    mine=(s['exec']['defaultAction'],sorted(s['exec'].get('allowedPaths') or []),s['fileAccess']['defaultAction'],sorted(s['fileAccess'].get('deniedPathPrefixes') or []),
          s['networkEgress']['defaultAction'],sorted(x[:-3] if x.endswith('/32') else x for x in s['networkEgress'].get('allowedCIDRs') or []),sorted(s['networkEgress'].get('allowedPorts') or []))
    frozen=(want['exec']['default'],want['exec']['allowed'],want['file']['default'],want['file']['denied'],want['net']['default'],want['net']['allowed_cidrs'],want['net']['allowed_ports'])
    if mine!=frozen:problems.append('policy of the Pod is not the frozen policy of '+app)
    if P['status'].get('decision')!='active' or P['status'].get('appliedPolicyGeneration')!=P['metadata']['generation']:problems.append('policy not active at start')
    uid=jget(d/'initial.json')['uid']
    reports=[]
    for l in (d/'evidence.jsonl').read_bytes().splitlines():
        if l.startswith(b'{'):
            o=json.loads(l).get('object')
            if o and o.get('status',{}).get('podUID')==uid and o['status'].get('policyGeneration')==P['metadata']['generation']:reports.append(o['status'])
    reports.append(jget(d/'T-last.json')['status'])
    keys=('execAllowed','execDenied','fileOpenDenied','connectDenied','connectAllowed','fileOpenAllowed','deviceAccessDenied')
    best={k:max(int(r.get('behavior',{}).get(k,0)) for r in reports) for k in keys}
    beats=[datetime.datetime.fromisoformat(r['lastHeartbeat'].replace('Z','+00:00')).timestamp()*1e9 for r in reports if r.get('lastHeartbeat')]
    if not beats or max(beats)+1e9<task[0]['utc']:problems.append('no signed report after the last probe')
    diff={DENIED[c]:best[DENIED[c]]-seen[c] for c in seen}
    allowed_ok=(best['execAllowed']>=sum(1 for r in phases['policy'] if r['case']=='X0' and r['row']['v']=='A') and best['connectAllowed']>=sum(1 for r in phases['policy'] if r['case']=='N0' and r['row']['v']=='A')
                and best['fileOpenAllowed']>=sum(1 for r in phases['policy'] if r['case']=='F0' and r['row']['v']=='A'))
    out['differences']=diff;out['discordances']=sum(abs(v) for v in diff.values())+(0 if allowed_ok else 1)
    out['counters']={k:best[k] for k in keys}
    return problems,out

def main(out_dir,complete=False):
    out_dir.mkdir(parents=True,exist_ok=True)
    problems=[];allcases=[];summary=dict(series=ID,slots=[])
    model=jget(N/'applications.json')
    roster=list(csv.DictReader((N/'slots.csv').read_text().splitlines()))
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
        pr,mine=derive(d,model)
        problems+=['%s: %s'%(name,p) for p in pr]
        if mine:
            theirs=jget(X/'analysis'/name/'result.json')
            if mine['forbidden']!=theirs['forbidden']:problems.append('%s: forbidden tally %s, the audit says %s'%(name,mine['forbidden'],theirs['forbidden']))
            if mine['controls_summary']!=theirs['controls_summary']:problems.append('%s: controls %s, the audit says %s'%(name,mine['controls_summary'],theirs['controls_summary']))
            if mine['discordances']!=theirs['discordances']:problems.append('%s: discordances %s, the audit says %s'%(name,mine['discordances'],theirs['discordances']))
            ours={(x['case'],x['suffix']):x['outcome'] for x in mine['cases']+mine['controls']};their={(x['case'],x['suffix']):x['outcome'] for x in theirs['cases']+theirs['controls']}
            if ours!=their:problems.append('%s: the class of at least one case differs from the audit'%name)
            for x in mine['cases']:allcases.append(dict(slot=name,app=mine['app'],case=x['case'],predicted=x['predicted'],native=x['native'],policy=x['policy'],outcome=x['outcome']))
            entry.update(app=mine['app'],forbidden=mine['forbidden'],discordances=mine['discordances'])
        summary['slots'].append(entry)
    rep=X/'report'/'results.json'
    if rep.exists():
        r=jget(rep)
        a=sorted((x['slot'],json.dumps(x['forbidden'],sort_keys=True),x['discordances']) for x in r['apps']);b=sorted((e['slot'],json.dumps(e['forbidden'],sort_keys=True),e['discordances']) for e in summary['slots'] if 'forbidden' in e)
        if a!=b:problems.append('report/results.json differs from the derivation')
    if allcases:
        with (out_dir/'cases.csv').open('w',newline='') as f:
            w=csv.DictWriter(f,fieldnames=list(allcases[0]),lineterminator='\n');w.writeheader();w.writerows(allcases)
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
