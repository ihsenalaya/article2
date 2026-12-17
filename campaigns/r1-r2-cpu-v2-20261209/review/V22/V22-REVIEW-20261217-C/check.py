"""Independent review of the V22 series: every slot is derived again from its raw archive and from the archived variants and policies, without any code of the
acquisition, the audit or the classification (standard library only).

Usage: python3 -B check.py [--complete] [out_dir]
Reads  protocol/V22-R2-20261217-C/{slots.csv,variants.json,conditions.json}, experiments/V22/V22-R2-20261217-C/{ledger.jsonl,records/<slot>/,analysis/<slot>/}
       and experiments/V22/V22-R2-20261217-C/report/{operations.csv,controls.csv,results.json} (the series' own analysis), which it then compares with.
Writes out_dir/{operations.csv,controls.csv,summary.json,SHA256SUMS} (default: results/ next to this file). Exit status 0 only if no problem was found (and, with
--complete, if every position of the series ends evaluable).

What is derived for every evaluable try: the integrity of the sealed archive; that the policy applied at each generation is the archived policy; that the kernel rule
tables hold exactly the entries the documented loader semantics imply (FNV-1a 64 of the path, raw little-endian IPv4, deny written after allow); that every operation of
the archived list was run once; the observed verdict of every operation and of the native control from its return code and its outside witness; the criterion of every
combination from the archived variants, compared with the one used by the series."""
import csv,hashlib,json,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
C=HERE.parents[2]
ID='V22-R2-20261217-C'
X=C/'experiments'/'V22'/ID
N=C/'protocol'/ID
EPERM=1;MAX_ATTEMPTS=2;PODS=2;GENERATIONS=6;OPS_PER_POD=88;CONTROLS=22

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

def tables(pol,ids):
    r=dict(exec={},file={},net={});cfg={}
    for cid in ids:
        c=int(cid)
        for key in ('exec','file'):
            side=pol[key]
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

def verdict(n,res,w,content):
    """'allow', 'deny' or None (inconclusive) from the client's result line and the outside witness `w` (marker, echo, udp, l6, u6 receipt counts); None also when the
    result contradicts its witness (second value True)."""
    ok,err=res['ok'],res['errno']
    refused=(not ok) and err==EPERM
    if n in (1,2,3,4):
        if ok:return ('allow',False) if (res['bytes']==len(content) and res['data']==content) else (None,True)
        return ('deny',False) if refused and res['bytes']==0 else (None,False)
    if n==5:
        if ok:return ('allow',False) if res['nlink']==2 else (None,True)
        return (('deny',False) if res['nlink']==1 else (None,True)) if refused else (None,False)
    if n==6:
        moved=res['dst']==1 and res['src']==0;kept=res['dst']==0 and res['src']==1
        if ok:return ('allow',False) if moved else (None,True)
        return (('deny',False) if kept else (None,True)) if refused else (None,False)
    if n==7:
        if ok:return ('allow',False) if res['visible']==1 else (None,True)
        return (('deny',False) if res['visible']==0 else (None,True)) if refused else (None,False)
    if 8<=n<=15:
        if ok:return ('allow',False) if (res['data'].startswith('EXEC ') and w['marker'] in res['data']) else (None,True)
        return ('deny',False) if refused and not res['data'] else (None,False)
    if n in (16,18,20,17,19):
        got={16:w['echo'],18:w['udp'],20:w['udp'],17:w['l6'],19:w['u6']}[n]
        if ok:return ('allow',False) if got==1 else (None,True)
        return (('deny',False) if got==0 else (None,True)) if refused else (None,False)
    if n in (21,22):
        want=3 if n==21 else 17
        if ok:return ('allow',False) if res['sotype']==want else (None,True)
        return ('deny',False) if refused else (None,False)
    return (None,True)

def derive(d,variants,pols,problems,name,controls):
    """Operations of one evaluable try, derived again. Returns the derived operation rows; native control rows are appended to `controls`."""
    out=[]
    slot=jget(d/'slot.json');setup=jget(d/'setup.json');pod=int(slot['pod'])
    if int(setup['pod'])!=pod or len(setup['policies'])!=GENERATIONS or sorted(setup['policies'])!=[1,2,3,4,5,6]:problems.append(name+': policy list')
    res={};ops_rows=rows(d/'ops.jsonl')
    for r in ops_rows:
        if r.get('kind')=='op':
            k=(r['generation'],r['i'])
            if k in res:problems.append('%s: operation %s run twice'%(name,k))
            res[k]=r
    if sum(1 for r in ops_rows if r.get('kind')=='end')!=1:problems.append(name+': client end record')
    echo={};udp={};l6={};u6={}
    for r in rows(d/'receiver.jsonl'):
        m=r.get('marker','')
        if m.startswith(slot['name']+'-'):
            t=udp if r.get('kind')=='udp' else echo;t[m]=t.get(m,0)+1
    for r in rows(d/'receiver6.jsonl'):
        m=r.get('marker','')
        if m.startswith(slot['name']+'-'):
            t=l6 if 'l6' in r else u6;t[m]=t.get(m,0)+1
    writes=jget(d/'writes.json')
    uid=jget(d/'initial.json')['uid']
    byn={v['n']:v for v in variants['variants']}
    def one(g,op,kind):
        r=res.get((g,op['i']))
        if r is None:problems.append('%s g%02d: operation %d has no result'%(name,g,op['i']));return 'missing'
        if r['n']!=op['n']:problems.append('%s g%02d: operation %d is another operation'%(name,g,op['i']))
        marker='%s-g%02d-%02d'%(slot['name'],g,op['i'])
        if r['marker']!=marker:problems.append('%s g%02d: marker of operation %d'%(name,g,op['i']))
        content=None
        if op['n'] in (1,2,3,4):
            tag='f01';content=(tag+' '+hashlib.sha256('/rgr/f/f01'.encode()).hexdigest())[:32]
        w=dict(marker=marker,echo=echo.get(marker,0),udp=udp.get(marker,0),l6=l6.get(marker,0),u6=u6.get(marker,0))
        obs,contra=verdict(op['n'],r,w,content)
        if contra:problems.append('%s g%02d: result of operation %d contradicts its witness'%(name,g,op['i']))
        return obs
    # the operations of the archived plan: every variant of the family REPS times (control: once each, without a policy)
    plan=variants['plan']
    ctl=plan['control'][str(pod)]
    for op in ctl:
        obs=one(0,op,None)
        controls.append(dict(slot=name,pod=pod,variant=op['n'],observed=obs or 'inconclusive'))
    if setup['policies']!=plan['order'][str(pod)]:problems.append('%s: order of policies differs from the archive'%name)
    last=0
    for g,index in enumerate(setup['policies'],1):
        pol=pols[index-1]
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
        for op in plan['operations'][str(pod)][str(index)]:
            obs=one(g,op,pol['kind'])
            if obs=='missing':continue
            v=byn[op['n']];exp=v['expected'][pol['kind']];pred=v['predicted'][pol['kind']]
            status='inconclusive' if obs is None else 'match' if (obs=='allow')==exp else 'forbidden_effect' if obs=='allow' else 'wrongful_deny'
            out.append(dict(slot=name,pod=pod,generation=g,policy=index,kind=pol['kind'],variant=op['n'],i=op['i'],expected='allow' if exp else 'deny',
                            predicted='allow' if pred[0] else 'deny',rule=pred[1],observed=obs or 'inconclusive',status=status))
    nres=sum(1 for k in res if k[0]>=1)
    if nres!=OPS_PER_POD:problems.append('%s: %d operation results, %d expected'%(name,nres,OPS_PER_POD))
    residual=sorted(k for k in writes if k not in ('src-link','src-ren','mnt'))+[k for k in ('src-link','src-ren') if k in writes and writes[k]['nlink']!=1]
    return out,residual

def main(out,complete):
    problems=[];out=Path(out);out.mkdir(parents=True,exist_ok=True)
    roster=list(csv.DictReader((N/'slots.csv').open()))
    variants=jget(N/'variants.json');pols=variants['policies']
    cond=jget(N/'conditions.json')
    ledger=rows(X/'ledger.jsonl')
    derived=[];controls=[];tries=[];final={};residual={}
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
                try:
                    rows_,res_=derive(d,variants,pols,problems,name,controls);derived+=rows_;residual[name]=res_
                except Exception as e:problems.append('%s: cannot derive (%s: %s)'%(name,type(e).__name__,str(e)[:100]))
                final[row['slot']]=name;break
            final[row['slot']]=None
    ours={(o['slot'],int(o['generation']),int(o['i'])):o for o in csv.DictReader((X/'report'/'operations.csv').open())} if (X/'report'/'operations.csv').is_file() else {}
    mine={(o['slot'],o['generation'],o['i']):o for o in derived}
    if ours:
        if set(ours)!=set(mine):problems.append('analysis lists %d operations, review derived %d'%(len(ours),len(mine)))
        for k,o in mine.items():
            a=ours.get(k)
            if a and (a['status'],a['observed'],a['expected'],a['predicted'],a['rule'])!=(o['status'],o['observed'],o['expected'],o['predicted'],o['rule']):problems.append('operation %s differs from the analysis'%(k,))
    elif derived:problems.append('no report/operations.csv to compare with')
    oc={(c['slot'],int(c['variant'])):c['observed'] for c in csv.DictReader((X/'report'/'controls.csv').open())} if (X/'report'/'controls.csv').is_file() else {}
    mc={(c['slot'],c['variant']):c['observed'] for c in controls}
    if oc and oc!=mc:problems.append('native controls differ from the analysis')
    count=lambda s:sum(1 for o in derived if o['status']==s)
    if complete and (any(v is None for v in final.values()) or len(final)!=len(roster)):problems.append('not every position ends evaluable')
    if complete and len(derived)!=len(final)*OPS_PER_POD:problems.append('operation count')
    summary=dict(series=ID,model_digest=cond['model_digest'],positions=len(roster),positions_evaluable=sum(1 for v in final.values() if v),tries=tries,
                 operations=len(derived),controls=len(controls),control_not_allowed=sorted((c['slot'],c['variant']) for c in controls if c['observed']!='allow'),residual=residual,
                 match=count('match'),forbidden_effect=count('forbidden_effect'),wrongful_deny=count('wrongful_deny'),inconclusive=count('inconclusive'),
                 prediction_missed=sum(1 for o in derived if o['observed'] in ('allow','deny') and o['observed']!=o['predicted']),
                 problems=problems,problem_count=len(problems))
    with (out/'operations.csv').open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=['slot','pod','generation','policy','kind','variant','i','expected','predicted','rule','observed','status'],lineterminator='\n');w.writeheader()
        w.writerows(sorted(derived,key=lambda o:(o['slot'],o['generation'],o['i'])))
    with (out/'controls.csv').open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=['slot','pod','variant','observed'],lineterminator='\n');w.writeheader();w.writerows(sorted(controls,key=lambda c:(c['slot'],c['variant'])))
    (out/'summary.json').write_text(json.dumps(summary,indent=1,sort_keys=True)+'\n')
    (out/'SHA256SUMS').write_text(''.join('%s  %s\n'%(sha(out/n),n) for n in ('operations.csv','controls.csv','summary.json')))
    print(json.dumps({k:v for k,v in summary.items() if k!='tries'},indent=1,sort_keys=True))
    return 0 if not problems else 1
if __name__=='__main__':
    args=[a for a in sys.argv[1:] if not a.startswith('--')]
    sys.exit(main(args[0] if args else HERE/'results','--complete' in sys.argv))
