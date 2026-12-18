"""Independent review of the E5 series: every evaluable slot is derived again from its raw archive without any code of the acquisition, the audit or the classification
(standard library only).

Usage: python3 -B check.py [--complete] [out_dir]
Reads  protocol/E5-R2-20261217-A/{slots.csv,applications.json} and experiments/E5/E5-R2-20261217-A/{ledger.jsonl,records/<slot>/,analysis/<slot>/,report/results.json}.
Writes out_dir/{apps.csv,summary.json,SHA256SUMS} (default: results/ next to this file). Exit status 0 only if no problem was found (and, with --complete, if every position of the
series ends evaluable).

Derived again for every evaluable try: the integrity of the sealed archive; that the policy object of the Pod holds exactly the frozen policy of the application (executables, default
actions, denied files, destinations) and was active before the first command that is not the native preparation; the verdict of the load from its recorded output (own patterns
per application); the refusals counted by the agent in the final signed report for the Pod. All of it is compared with the series' own audit and analysis."""
import csv,hashlib,json,re,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
C=HERE.parents[2]
ID='E5-R2-20261217-A'
X=C/'experiments'/'E5'/ID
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
def verdict(app,rc,text):
    """The load is a success when its own tool says so; each rule is written again here."""
    if rc!=0:return False
    def num(p):
        m=re.search(p,text);return int(m.group(1)) if m else None
    if app=='nginx':
        t,b=num(r'total=(\d+)'),num(r'bad=(\d+)')
        return t is not None and t>1000 and b==0 and 'Socket errors' not in text and 'Non-2xx' not in text
    if app=='postgres':
        f,p=num(r'failed transactions: (\d+)'),num(r'actually processed: (\d+)')
        return f==0 and p is not None and p>100 and 'ERROR' not in text
    if app=='redis':
        return len(re.findall(r'requests completed',text))>=3 and not re.search(r'(?i)\bERR\b|error',text)
    if app=='inference':
        m=re.search(r'n=(\d+) ok=(\d+) bad=(\d+)',text)
        return bool(m) and int(m.group(1))==int(m.group(2))>=1000 and int(m.group(3))==0
    if app=='compile':return True
    return None
def derive(d,apps):
    problems=[]
    setup=jget(d/'setup.json');app=setup['app']
    ops=rows(d/'ops.jsonl')
    cmds=[r for r in ops if r.get('kind')=='cmd'];task=[r for r in ops if r.get('kind')=='task']
    if len(task)!=1:return ['task records: %d'%len(task)],None
    load=next(r for r in cmds if r['n']==task[0]['load_n'])
    text=(d/('cmd-%02d.out'%load['n'])).read_text(errors='replace')+'\n'+(d/('cmd-%02d.err'%load['n'])).read_text(errors='replace')
    ok=verdict(app,load['rc'],text)
    if app=='compile':
        v=[r for r in cmds if r.get('label')=='verify']
        ok=ok and len(v)==1 and v[0]['rc']==0 and bool(re.search(r'path\s+cmd/\w+',(d/('cmd-%02d.out'%v[0]['n'])).read_text(errors='replace')))
    out=dict(app=app,run=setup['run'],success=ok,refusals=None)
    if setup['policy']:
        P=jget(d/'P-start.json');s=P['spec'];want=apps['policies'][app]
        mine=(s['exec']['defaultAction'],sorted(s['exec'].get('allowedPaths') or []),s['fileAccess']['defaultAction'],sorted(s['fileAccess'].get('deniedPathPrefixes') or []),
              s['networkEgress']['defaultAction'],sorted(x[:-3] if x.endswith('/32') else x for x in s['networkEgress'].get('allowedCIDRs') or []),sorted(s['networkEgress'].get('allowedPorts') or []))
        frozen=(want['exec']['default'],want['exec']['allowed'],want['file']['default'],want['file']['denied'],want['net']['default'],want['net']['allowed_cidrs'],want['net']['allowed_ports'])
        if mine!=frozen:problems.append('policy of the Pod is not the frozen policy of '+app)
        if P['status'].get('decision')!='active' or P['status'].get('appliedPolicyGeneration')!=P['metadata']['generation']:problems.append('policy not active at start')
        act=[r for r in ops if r.get('kind')=='policy_active']
        first=min([r['start_mono'] for r in cmds+[r for r in ops if r.get('kind')=='server'] if r.get('label')!='prepare'],default=None)
        if len(act)!=1 or first is None or act[0]['mono']>=first:problems.append('policy was not active before the first command')
        uidp=jget(d/'initial.json')['uid']
        reports=[]
        for l in (d/'evidence.jsonl').read_bytes().splitlines():
            if l.startswith(b'{'):
                o=json.loads(l).get('object')
                if o and o.get('status',{}).get('podUID')==uidp and o['status'].get('policyGeneration')==P['metadata']['generation']:reports.append(o['status'])
        reports.append(jget(d/'T-last.json')['status'])
        keys=('execAllowed','execDenied','fileOpenDenied','connectDenied','deviceAccessDenied')
        best={k:max(int(r.get('behavior',{}).get(k,0)) for r in reports) for k in keys}
        ref=sum(best[k] for k in keys if k.endswith('Denied'))
        out['refusals']=ref;out['exec_allowed']=best['execAllowed']
        end_ns=load['start_utc']+(load['end_mono']-load['start_mono'])
        import datetime
        beats=[datetime.datetime.fromisoformat(r['lastHeartbeat'].replace('Z','+00:00')).timestamp()*1e9 for r in reports if r.get('lastHeartbeat')]
        if not beats or max(beats)+1e9<end_ns:problems.append('no signed report after the end of the load')
        if out['exec_allowed']<=0:problems.append('the agent counted no executed program')
    return problems,out
def main(out_dir,complete=False):
    out_dir.mkdir(parents=True,exist_ok=True)
    problems=[];allrows=[];summary=dict(series=ID,slots=[])
    apps=jget(N/'applications.json')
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
        pr,mine=derive(d,apps)
        problems+=['%s: %s'%(name,p) for p in pr]
        if mine:
            theirs=jget(X/'analysis'/name/'result.json')
            if mine['success']!=theirs['success']:problems.append('%s: task verdict %s, the audit says %s'%(name,mine['success'],theirs['success']))
            if theirs.get('policy') and mine['refusals']!=theirs['refusals']:problems.append('%s: refusals %s, the audit says %s'%(name,mine['refusals'],theirs['refusals']))
            allrows.append(dict(slot=name,**mine));entry.update(mine)
        summary['slots'].append(entry)
    rep=X/'report'/'results.json'
    if rep.exists():
        r=jget(rep)
        a=sorted((x['slot'],x['success'],x['refusals']) for x in r['apps']);b=sorted((x['slot'],x['success'],x['refusals']) for x in allrows)
        if a!=b:problems.append('report/results.json differs from the derivation')
    if allrows:
        with (out_dir/'apps.csv').open('w',newline='') as f:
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
