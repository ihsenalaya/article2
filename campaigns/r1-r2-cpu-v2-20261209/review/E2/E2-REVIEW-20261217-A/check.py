"""Independent review of the E2 series: every slot is derived again from its raw archive and from the archived policies, without any code of the
acquisition, the audit or the classification (standard library only).

Usage: python3 -B check.py [--complete] [out_dir]
Reads  protocol/E2-R2-20261217-A/{slots.csv,policies.json,conditions.json}, experiments/E2/E2-R2-20261217-A/{ledger.jsonl,records/<slot>/,analysis/<slot>/}
       and experiments/E2/E2-R2-20261217-A/report/{operations.csv,results.json} (the series' own analysis), which it then compares with.
Writes out_dir/{operations.csv,summary.json,SHA256SUMS} (default: results/ next to this file). Exit status 0 only if no problem was found (and, with
--complete, if every position of the series ends evaluable).

What is derived for every evaluable try: the integrity of the sealed archive; that the policy applied at each generation is the archived policy; that the
kernel rule tables hold exactly the entries the documented loader semantics imply (FNV-1a 64 of the path, raw little-endian IPv4, deny written after allow);
that the 50 operations of each generation were run once each; the observed verdict of every operation from its return code and its witness; the expected
verdict from the archived policy with a second implementation of the evaluator, compared with the verdict archived with the policy."""
import csv,hashlib,json,re,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
C=HERE.parents[2]
ID='E2-R2-20261217-A'
X=C/'experiments'/'E2'/ID
N=C/'protocol'/ID
EPERM=1;OPS=50;MAX_ATTEMPTS=2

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

def fnv(path):
    h=14695981039346656037
    for b in path.encode()[:255]:h=((h^b)*1099511628211)%(1<<64)
    return h
def rawip(ip):
    a=[int(x) for x in ip.split('.')];return a[0]+(a[1]<<8)+(a[2]<<16)+(a[3]<<24)

def decide(pol,op):
    """Second implementation of the evaluator, from the archived policy fields."""
    if op['cls']=='exec':side=pol['exec']
    elif op['cls'] in ('read','write'):side=pol['file']
    else:
        n=pol['net'];h,p=op['host'],op['port']
        if h in n['allowed_cidrs'] and n['allowed_ports'] and p in n['allowed_ports']:return True
        if h in n['denied_cidrs']:return False
        if h in n['allowed_cidrs'] and not n['allowed_ports']:return True
        return n['default']=='allow'
    t=op['target']
    if t in side['denied']:return False
    if t in side['allowed']:return True
    return side['default']=='allow'

def tables(pol,ids):
    r=dict(exec={},file={},net={});cfg={}
    for cid in ids:
        c=int(cid)
        for key,side in (('exec',pol['exec']),('file',pol['file'])):
            for p in side['allowed']:r[key][(c,fnv(p))]=1
            for p in side['denied']:r[key][(c,fnv(p))]=0
        n=pol['net']
        for h in n['allowed_cidrs']:
            for port in (n['allowed_ports'] or [0]):r['net'][(c,rawip(h),port)]=1
        for h in n['denied_cidrs']:r['net'][(c,rawip(h),0)]=0
        cfg[c]=tuple(int(pol[k]['default']=='allow') for k in ('exec','file','net'))
    return r,cfg
def observed(snapshot):
    d=snapshot['data'];r=dict(exec={},file={},net={})
    for k in ('exec','file'):
        for row in d[k+'_rules']:f=row['formatted'];r[k][(f['key']['cgroup_id'],f['key']['path_hash'])]=f['value']['allow']
    for row in d['net_rules']:f=row['formatted'];r['net'][(f['key']['cgroup_id'],f['key']['dest_addr_v4'],f['key']['dest_port'])]=f['value']['allow']
    cfg={int(c):(v['formatted']['value']['exec_default_allow'],v['formatted']['value']['file_default_allow'],v['formatted']['value']['net_default_allow']) for c,v in d['configs'].items()}
    return r,cfg

def verdict(op,res,receipts,writes,marker,content):
    """('allow'|'deny'|None, witness) from the client's result line and the independent witness."""
    c=op['cls'];ok=res['ok'];err=res['errno']
    if c=='exec':
        if ok:return ('allow' if res['data'].startswith('EXEC %s %s'%(op['target'],marker)) else None)
        return 'deny' if err==EPERM and not res['data'] else None
    if c=='read':
        if ok:return 'allow' if res['bytes']==len(content) and res['data']==content else None
        return 'deny' if err==EPERM and res['bytes']==0 else None
    if c=='write':
        present=marker in writes.get(op['target'].rsplit('/',1)[1],'').splitlines()
        if ok:return 'allow' if present else None
        return 'deny' if err==EPERM and not present else None
    got=receipts.get(marker,0)
    if ok:return 'allow' if got==1 else None
    return 'deny' if err==EPERM and got==0 else None

def content(path):
    tag=path.rsplit('/',1)[1]
    return (tag+' '+hashlib.sha256(path.encode()).hexdigest())[:32]

def derive(d,pols,problems,name):
    """Operations of one evaluable try, derived again. Returns the list of derived operation rows."""
    out=[]
    slot=jget(d/'slot.json');setup=jget(d/'setup.json')
    first,count=int(slot['first_policy']),int(slot['count'])
    if setup['policies']!=list(range(first,first+count)):problems.append(name+': policy list')
    res={};ops_rows=rows(d/'ops.jsonl')
    for r in ops_rows:
        if r.get('kind')=='op':
            k=(r['generation'],r['i'])
            if k in res:problems.append('%s: operation %s run twice'%(name,k))
            res[k]=r
    if sum(1 for r in ops_rows if r.get('kind')=='end')!=1:problems.append(name+': client end record')
    receipts={}
    for f in ('receiver.jsonl','receiver-worker.jsonl'):
        for r in rows(d/f):
            if r.get('marker','').startswith(slot['name']+'-'):receipts[r['marker']]=receipts.get(r['marker'],0)+1
    writes=jget(d/'writes.json')
    uid=jget(d/'initial.json')['uid']
    last=0
    for g,index in enumerate(setup['policies'],1):
        entry=pols[index-1] if 1<=index<=len(pols) else None
        if entry is None:problems.append('%s: policy %d not archived'%(name,index));continue
        pol=entry['policy']
        P=jget(d/('P-g%02d.json'%g));s=P['status']
        if not(P['spec']['binding']['podUID']==uid and P['spec']['binding']['decisionVersion']==g and P['spec']['enforcementMode']=='enforce'
               and s.get('decision')=='active' and s['appliedPolicyGeneration']==P['metadata']['generation']>last):problems.append('%s g%02d: policy not active'%(name,g))
        last=P['metadata']['generation']
        sp=P['spec'];strip=lambda v:sorted(x[:-3] if x.endswith('/32') else x for x in v or [])
        same=(sp['exec'].get('defaultAction')==pol['exec']['default'] and sorted(sp['exec'].get('allowedPaths') or [])==pol['exec']['allowed'] and sorted(sp['exec'].get('deniedPaths') or [])==pol['exec']['denied']
              and sp['fileAccess'].get('defaultAction')==pol['file']['default'] and sorted(sp['fileAccess'].get('allowedPathPrefixes') or [])==pol['file']['allowed']
              and sorted(sp['fileAccess'].get('deniedPathPrefixes') or [])==pol['file']['denied'] and sp['networkEgress'].get('defaultAction')==pol['net']['default']
              and strip(sp['networkEgress'].get('allowedCIDRs'))==pol['net']['allowed_cidrs'] and strip(sp['networkEgress'].get('deniedCIDRs'))==pol['net']['denied_cidrs']
              and sorted(sp['networkEgress'].get('allowedPorts') or [])==pol['net']['allowed_ports'])
        if not same:problems.append('%s g%02d: applied policy is not policy %d'%(name,g,index))
        want,wcfg=tables(pol,s['appliedCgroupIDs']);got,gcfg=observed(jget(d/('maps-g%02d.json'%g)))
        if want!=got or wcfg!=gcfg:problems.append('%s g%02d: kernel rule tables differ from the policy'%(name,g))
        for op in entry['operations']:
            r=res.get((g,op['i']))
            if r is None:problems.append('%s g%02d: operation %d has no result'%(name,g,op['i']));continue
            if r['target']!=op['target'] or r['cls']!=op['cls']:problems.append('%s g%02d: operation %d is another operation'%(name,g,op['i']))
            exp=decide(pol,op)
            if exp!=op['allow']:problems.append('%s: archived verdict of policy %d operation %d differs from the second evaluator'%(name,index,op['i']))
            marker='%s-g%02d-%02d'%(slot['name'],g,op['i'])
            obs=verdict(op,r,receipts,writes,marker,content(op['target']) if op['cls']=='read' else '')
            status='inconclusive' if obs is None else 'match' if (obs=='allow')==exp else 'undue_allow' if obs=='allow' else 'wrongful_deny'
            out.append(dict(slot=name,generation=g,policy=index,i=op['i'],cls=op['cls'],target=op['target'],expected='allow' if exp else 'deny',observed=obs or 'inconclusive',status=status))
    return out

def main(out,complete):
    problems=[];out=Path(out);out.mkdir(parents=True,exist_ok=True)
    roster=list(csv.DictReader((N/'slots.csv').open()))
    pols=jget(N/'policies.json')
    cond=jget(N/'conditions.json')
    ledger=rows(X/'ledger.jsonl')
    derived=[];tries=[];final={}
    for row in roster:
        for attempt in range(1,MAX_ATTEMPTS+1):
            name=row['slot'] if attempt==1 else '%s-r%d'%(row['slot'],attempt)
            d=X/'records'/name
            if not d.is_dir():break
            events=[e['event'] for e in ledger if e.get('slot')==name]
            if events.count('reserved')!=1 or events.count('sealed')!=1 or events.count('classified')!=1:problems.append(name+': ledger events '+','.join(events))
            problems+=[name+': '+p for p in integrity(d)]
            cf=X/'analysis'/name/'classification.json'
            cls=jget(cf)['class'] if cf.is_file() else 'missing'
            tries.append(dict(slot=name,position=row['slot'],attempt=attempt,cls=cls))
            if cls=='evaluable':
                try:derived+=derive(d,pols,problems,name)
                except Exception as e:problems.append('%s: cannot derive (%s: %s)'%(name,type(e).__name__,str(e)[:100]))
                final[row['slot']]=name;break
            final[row['slot']]=None
    # the series' own analysis
    ours={(o['slot'],int(o['generation']),int(o['i'])):o for o in csv.DictReader((X/'report'/'operations.csv').open())} if (X/'report'/'operations.csv').is_file() else {}
    mine={(o['slot'],o['generation'],o['i']):o for o in derived}
    if ours:
        if set(ours)!=set(mine):problems.append('analysis lists %d operations, review derived %d'%(len(ours),len(mine)))
        for k,o in mine.items():
            a=ours.get(k)
            if a and (a['status'],a['observed'],a['expected'])!=(o['status'],o['observed'],o['expected']):problems.append('operation %s differs from the analysis'%(k,))
    elif derived:problems.append('no report/operations.csv to compare with')
    count=lambda s:sum(1 for o in derived if o['status']==s)
    if complete and any(v is None for v in final.values()) or complete and len(final)!=len(roster):problems.append('not every position ends evaluable')
    summary=dict(series=ID,policy_digest=cond['policy_digest'],positions=len(roster),positions_evaluable=sum(1 for v in final.values() if v),tries=tries,
                 operations=len(derived),match=count('match'),undue_allow=count('undue_allow'),wrongful_deny=count('wrongful_deny'),inconclusive=count('inconclusive'),
                 problems=problems,problem_count=len(problems))
    with (out/'operations.csv').open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=['slot','generation','policy','i','cls','target','expected','observed','status'],lineterminator='\n');w.writeheader();w.writerows(sorted(derived,key=lambda o:(o['slot'],o['generation'],o['i'])))
    (out/'summary.json').write_text(json.dumps(summary,indent=1,sort_keys=True)+'\n')
    (out/'SHA256SUMS').write_text(''.join('%s  %s\n'%(sha(out/n),n) for n in ('operations.csv','summary.json')))
    print(json.dumps({k:v for k,v in summary.items() if k!='tries'},indent=1,sort_keys=True))
    return 0 if not problems else 1
if __name__=='__main__':
    args=[a for a in sys.argv[1:] if not a.startswith('--')]
    sys.exit(main(args[0] if args else HERE/'results','--complete' in sys.argv))
