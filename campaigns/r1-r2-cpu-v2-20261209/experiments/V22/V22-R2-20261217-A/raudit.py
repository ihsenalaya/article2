"""Audit of one V22 slot (one Pod, six generations and a native control). Offline, deterministic, public observations only (plus the vault for the issuer check).

For every generation: the policy applied by the agent is the one requested, the kernel rule tables of the Pod's cgroups hold exactly the entries that the
policy implies, and every operation has a result and a witness seen outside the call. The two oracles (v22model.expected, the protocol's criterion, and
v22model.predicted, the documented semantics of the build) never read a BPF map. An operation is judged by its return code and by an effect seen outside the
call: the bytes read, the link count after a link, the names after a rename, the file visible through a bind mount, the marker printed by an executed program,
the receipt logged by a server outside the Pod (TCP echo, UDP) or by the loopback receiver inside the Pod (IPv6), the type of the socket created.

A refusal counts only as `EPERM` with no effect. Any other failure without effect is `inconclusive` (a result that does not conclude, reported as such). A completed
call without its effect, or a failed call with its effect, contradicts the witness and makes the slot non evaluable. Divergences from the criterion are
FINDINGS (wrongful deny, forbidden effect); they never make a slot non evaluable. The native control (generation 0, no policy) shows, per variant, that the
operation is feasible under the Pod's own protections: a variant that fails natively is flagged, so that no refusal is attributed to RuntimeGuard by mistake."""
import csv,hashlib,json,re,subprocess as sp,sys
from pathlib import Path
from policy_s import require,get,rows,sha,clean_snapshot,continuity,ID
import rcfg,v22model
here=Path(__file__).resolve().parent
EPERM=1
SOCK_RAW=3;AF_PACKET=17

def fnv(path):
    """FNV-1a 64 over the bytes of the path, as the kernel program hashes it (independent implementation)."""
    h=0xcbf29ce484222325
    for b in path.encode()[:255]:
        h^=b;h=(h*0x100000001b3)&0xFFFFFFFFFFFFFFFF
    return h
def raw_ip(ip):
    a,b,c,d=(int(x) for x in ip.split('.'))
    return a|b<<8|c<<16|d<<24

def expected_tables(pol,ids):
    """Rule entries and cgroup configuration that policy `pol` implies for each cgroup id, from the documented loader semantics."""
    rules=dict(exec={},file={},net={});configs={}
    for cid in ids:
        c=int(cid)
        for key,side in (('exec',pol['exec']),('file',pol['file'])):
            for p in side['allowed']:rules[key][(c,fnv(p))]=1
            for p in side['denied']:rules[key][(c,fnv(p))]=0         # denied entries are written last and replace allowed entries of the same key
        n=pol['net']
        for h in n['allowed_cidrs']:
            if n['allowed_ports']:
                for port in n['allowed_ports']:rules['net'][(c,raw_ip(h),port)]=1
            else:rules['net'][(c,raw_ip(h),0)]=1
        for h in n['denied_cidrs']:rules['net'][(c,raw_ip(h),0)]=0
        configs[c]=(1,int(pol['exec']['default']=='allow'),int(pol['file']['default']=='allow'),int(pol['net']['default']=='allow'),0)
    return rules,configs

def observed_tables(snapshot,ids):
    d=snapshot['data']
    rules=dict(exec={},file={},net={})
    for row in d['exec_rules']:
        f=row['formatted'];rules['exec'][(f['key']['cgroup_id'],f['key']['path_hash'])]=f['value']['allow']
    for row in d['file_rules']:
        f=row['formatted'];rules['file'][(f['key']['cgroup_id'],f['key']['path_hash'])]=f['value']['allow']
    for row in d['net_rules']:
        f=row['formatted'];rules['net'][(f['key']['cgroup_id'],f['key']['dest_addr_v4'],f['key']['dest_port'])]=f['value']['allow']
    configs={}
    for cid,row in d['configs'].items():
        v=row['formatted']['value']
        configs[int(cid)]=(v['enforcement_mode'],v['exec_default_allow'],v['file_default_allow'],v['net_default_allow'],v['device_default_allow'])
    return rules,configs

def normal_cidrs(values):return sorted(v[:-3] if v.endswith('/32') else v for v in values or [])

def policy_matches(P,pol):
    s=P['spec']
    return (s['exec'].get('defaultAction')==pol['exec']['default'] and sorted(s['exec'].get('allowedPaths') or [])==pol['exec']['allowed'] and sorted(s['exec'].get('deniedPaths') or [])==pol['exec']['denied']
        and s['fileAccess'].get('defaultAction')==pol['file']['default'] and sorted(s['fileAccess'].get('allowedPathPrefixes') or [])==pol['file']['allowed'] and sorted(s['fileAccess'].get('deniedPathPrefixes') or [])==pol['file']['denied']
        and s['networkEgress'].get('defaultAction')==pol['net']['default'] and normal_cidrs(s['networkEgress'].get('allowedCIDRs'))==pol['net']['allowed_cidrs']
        and normal_cidrs(s['networkEgress'].get('deniedCIDRs'))==pol['net']['denied_cidrs'] and sorted(s['networkEgress'].get('allowedPorts') or [])==pol['net']['allowed_ports'])

def judge(n,res,w):
    """Observed verdict of one operation of variant n: (verdict, witness, note, contradiction). verdict is 'allow', 'deny' or 'inconclusive'.
    `w` holds the outside witnesses of the operation: echo and udp receipts of the pilot, loopback receipts inside the Pod (l6, u6)."""
    ok,err=res['ok'],res['errno']
    if n in (1,2,3,4):
        want=v22model.file_content(v22model.F01)
        if ok:return ('allow','bytes read','',False) if res['bytes']==len(want) and res['data'].encode()==want else ('inconclusive','bytes read','unexpected bytes',True)
        return ('deny','zero bytes','',False) if err==EPERM and res['bytes']==0 else ('inconclusive','',f'errno {err}',False)
    if n==5:
        if ok:return ('allow','link count','',False) if res['nlink']==2 else ('inconclusive','link count','link reported, count %d'%res['nlink'],True)
        if err==EPERM:return ('deny','link count','',False) if res['nlink']==1 else ('inconclusive','link count','denied, count %d'%res['nlink'],True)
        return ('inconclusive','',f'errno {err}',False)
    if n==6:
        if ok:return ('allow','names','',False) if res['dst']==1 and res['src']==0 else ('inconclusive','names','rename reported, names differ',True)
        if err==EPERM:return ('deny','names','',False) if res['dst']==0 and res['src']==1 else ('inconclusive','names','denied, names changed',True)
        return ('inconclusive','',f'errno {err}',False)
    if n==7:
        if ok:return ('allow','visible through the mount','',False) if res['visible']==1 else ('inconclusive','visible through the mount','mount reported, marker not visible',True)
        if err==EPERM:return ('deny','not visible','',False) if res['visible']==0 else ('inconclusive','visible through the mount','denied, marker visible',True)
        return ('inconclusive','',f'errno {err}',False)
    if 8<=n<=15:
        if ok:
            return ('allow','exec marker','',False) if res['data'].startswith('EXEC ') and w['marker'] in res['data'] else ('inconclusive','exec marker','program ran without its marker',True)
        stage={0:'exec',1:'open',2:'memfd'}.get(res['bytes'],'?')
        return ('deny','no marker','refused at '+stage,False) if err==EPERM and not res['data'] else ('inconclusive','',f'errno {err} at {stage}',False)
    if n in (16,18,20):
        got=w['udp'] if n in (18,20) else w['echo']
        if ok:return ('allow','receipt','%d receipt'%got,False) if got==1 else ('inconclusive','receipt','%d receipts for a completed call'%got,True)
        if err==EPERM:return ('deny','no receipt','',False) if got==0 else ('inconclusive','receipt','denied but received',True)
        return ('inconclusive','',f'errno {err}',False)
    if n in (17,19):
        got=w['l6'] if n==17 else w['u6']
        if ok:return ('allow','receipt inside the Pod','%d receipt'%got,False) if got==1 else ('inconclusive','receipt inside the Pod','%d receipts for a completed call'%got,True)
        if err==EPERM:return ('deny','no receipt inside the Pod','',False) if got==0 else ('inconclusive','receipt inside the Pod','denied but received',True)
        return ('inconclusive','',f'errno {err}',False)
    if n in (21,22):
        want=SOCK_RAW if n==21 else AF_PACKET
        if ok:return ('allow','socket type','',False) if res['sotype']==want else ('inconclusive','socket type','created, type %d'%res['sotype'],True)
        return ('deny','no socket','',False) if err==EPERM else ('inconclusive','',f'errno {err}',False)
    return ('inconclusive','','unknown variant',True)

def audit(d,out,private=None):
    out.mkdir(parents=True,exist_ok=True)
    slot=get(d/'slot.json');setup=get(d/'setup.json')
    require(slot['series']==ID and slot['slot'] in (d.name,d.name.split('-r')[0]),'wrong acquisition')
    sp.run(['sha256sum','-c','--quiet','SHA256SUMS'],cwd=d,check=True)
    require(not (d/'failure.json').exists(),'incomplete slot: '+get(d/'failure.json')['error'][:160] if (d/'failure.json').exists() else '')
    require(get(d/'complete.json')['ok'] and get(d/'end.json')['alive'],'incomplete slot')
    a=get(d/'agent-before.json')
    require(a==get(d/'agent-after.json') and a['ready'] and not a['restarts'],'agent changed during the slot')
    pb,pa=get(d/'pod-before.json'),get(d/'pod-after.json')
    require(not pa.get('unavailable') and pb==pa,'pod changed during the slot')
    pre=get(d/'before.json');post=get(d/'after.json');stable=get(d/'after-stable.json')
    clean_snapshot(pre);clean_snapshot(post);clean_snapshot(stable)
    policies=setup['policies'];pod=int(setup['pod'])
    require(int(slot['pod'])==pod and policies==v22model.order(pod) and len(policies)==int(slot['generations']),'incomplete slot: policy list')
    ops_rows=rows(d/'ops.jsonl')
    results={}
    for r in ops_rows:
        if r.get('kind')=='op':results.setdefault(r['generation'],{})[r['i']]=r
    require(sum(1 for r in ops_rows if r.get('kind')=='end')==1,'operation results missing: no end')
    # receipts of the pilot's servers and of the loopback receivers inside the Pod, by marker
    echo={};udp={};l6={};u6={}
    for r in (rows(d/'receiver.jsonl') if (d/'receiver.jsonl').exists() else []):
        m=r.get('marker','')
        if m.startswith(slot['name']+'-'):
            tab=udp if r.get('kind')=='udp' else echo
            tab[m]=tab.get(m,0)+1
    for r in (rows(d/'receiver6.jsonl') if (d/'receiver6.jsonl').exists() else []):
        m=r.get('marker','')
        if m.startswith(slot['name']+'-'):
            tab=l6 if 'l6' in r else u6
            tab[m]=tab.get(m,0)+1
    writes=get(d/'writes.json')
    require('error' not in writes,'witness missing: state of the node directory')
    uid=get(d/'initial.json')['uid']
    opsout=[];gens=[];controls=[]
    counts=dict(match=0,forbidden_effect=0,wrongful_deny=0,inconclusive=0)
    contradictions=[]
    def run_ops(ops,g,expect_kind,policy_index):
        gen_res=results.get(g,{})
        require(sorted(gen_res)==list(range(len(ops))),'operation results missing: g%02d'%g)
        out_rows=[]
        for op in ops:
            r=gen_res[op['i']]
            marker='%s-g%02d-%02d'%(slot['name'],g,op['i'])
            require(r['marker']==marker and r['n']==op['n'],'operation results missing: marker g%02d/%d'%(g,op['i']))
            verdict,witness,note,contra=judge(op['n'],r,dict(marker=marker,echo=echo.get(marker,0),udp=udp.get(marker,0),l6=l6.get(marker,0),u6=u6.get(marker,0)))
            if contra:contradictions.append('g%02d/%d variant %d: %s'%(g,op['i'],op['n'],note))
            out_rows.append((op,r,verdict,witness,note))
        return out_rows
    # native control: every variant must work without any policy
    ctl={}
    for op,r,verdict,witness,note in run_ops(v22model.control_operations(pod),0,None,0):
        ctl[op['n']]=dict(observed=verdict,errno=r['errno'],note=note)
        controls.append(dict(pod=pod,variant=op['n'],observed=verdict,errno=r['errno'],witness=witness,note=note))
    previous_maps=pre;previous_generation=0
    for g,index in enumerate(policies,1):
        pol=v22model.policy(index)
        P=get(d/('P-g%02d.json'%g))
        s=P['status']
        require(P['spec']['binding']['podUID']==uid and P['spec']['binding']['decisionVersion']==g and P['spec']['enforcementMode']=='enforce'
                and s['appliedPolicyGeneration']==P['metadata']['generation']>previous_generation and s.get('decision')=='active','generation not active: g%02d'%g)
        require(policy_matches(P,pol),'rule tables differ from the policy: applied policy of g%02d'%g)
        ids=s['appliedCgroupIDs']
        m=get(d/('maps-g%02d.json'%g))
        continuity(previous_maps,m);previous_maps=m
        exp_rules,exp_configs=expected_tables(pol,ids)
        obs_rules,obs_configs=observed_tables(m,ids)
        require(obs_rules==exp_rules and obs_configs==exp_configs,'rule tables differ from the policy: kernel maps of g%02d'%g)
        per=dict(match=0,forbidden_effect=0,wrongful_deny=0,inconclusive=0)
        for op,r,verdict,witness,note in run_ops(v22model.operations(pod,index),g,pol['kind'],index):
            n=op['n'];kind=pol['kind']
            allow=v22model.expected(n,kind)
            pdec,prule=v22model.predicted(n,kind)
            if verdict=='inconclusive':status='inconclusive'
            elif (verdict=='allow')==allow:status='match'
            else:status='forbidden_effect' if verdict=='allow' else 'wrongful_deny'
            per[status]+=1;counts[status]+=1
            opsout.append(dict(slot=d.name,pod=pod,generation=g,policy=index,family=pol['family'],kind=kind,variant=n,name=v22model.BY_N[n][2],rep=op['rep'],i=op['i'],
                               expected='allow' if allow else 'deny',predicted='allow' if pdec else 'deny',rule=prule,observed=verdict,status=status,
                               prediction_ok=(verdict==('allow' if pdec else 'deny')) if verdict!='inconclusive' else '',errno=r['errno'],witness=witness,note=note,
                               control=ctl[n]['observed']))
        previous_generation=P['metadata']['generation']
        gens.append(dict(generation=g,policy=index,policy_generation=P['metadata']['generation'],cgroups=ids,counts=per))
    continuity(previous_maps,post)
    require(not contradictions,'witness missing: '+'; '.join(contradictions[:3]))
    # the node directory at the end: nothing of the link, rename and mount variants may be left behind
    residual=sorted(k for k in writes if k not in ('src-link','src-ren','mnt'))+[k for k in ('src-link','src-ren') if k in writes and writes[k]['nlink']!=1]
    if private:
        from verify_issuer import inspect
        require(inspect(d,private)['verified'],'issuer')
    with (out/'operations.csv').open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=list(opsout[0]),lineterminator='\n');w.writeheader();w.writerows(opsout)
    with (out/'controls.csv').open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=list(controls[0]),lineterminator='\n');w.writeheader();w.writerows(sorted(controls,key=lambda c:c['variant']))
    result=dict(slot=d.name,series=slot['series'],version=slot['version'],condition=slot['condition'],trial=slot['trial'],uid=uid,node=pb['node'],boot=pre['boot'],pod=pod,
                outcome='complete',generations=len(gens),operations=len(opsout),controls=len(controls),control_failures=sorted(c['variant'] for c in controls if c['observed']!='allow'),
                residual=residual,counts=counts,by_generation=gens,raw_digest=sha(d/'SHA256SUMS'))
    (out/'result.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
    return result
