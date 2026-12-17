"""Audit of one E2 slot (one Pod, PER_POD generations). Offline, deterministic, public observations only (plus the vault for the issuer check).

For every generation: the policy applied by the agent is the one requested, the kernel rule tables of the Pod's cgroups hold exactly the entries
that the policy implies, and each of the 50 operations has a result and a witness. The oracle (e2model.decide) never reads a BPF map. An operation
is judged by its return code and by an effect seen outside the call: the marker printed by the executed program, the bytes read, the content of the
file on the node, or the receipt logged by a server outside the Pod. Divergences are findings; missing or contradictory witnesses make the slot
non evaluable."""
import hashlib,json,re,subprocess as sp,sys
from pathlib import Path
from policy_s import require,get,rows,sha,clean_snapshot,continuity,ID
import rcfg,e2model
here=Path(__file__).resolve().parent
EPERM=1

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
        for key,side,paths in (('exec',pol['exec'],e2model.EXEC),('file',pol['file'],e2model.FILES)):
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

def judge(op,res,receipts,writes,slot_name,g):
    """Observed verdict of one operation: ('allow'|'deny'|'inconclusive', witness, note). `res` is the client's result line."""
    marker='%s-g%02d-%02d'%(slot_name,g,op['i'])
    if op['cls']=='exec':
        if res['ok']:
            ok=res['data'].startswith('EXEC '+op['target']+' '+marker)
            return ('allow','exec marker','') if ok else ('inconclusive','exec marker','program ran without its marker')
        return ('deny','no marker','') if res['errno']==EPERM and not res['data'] else ('inconclusive','',f"errno {res['errno']}")
    if op['cls']=='read':
        want=e2model.file_content(op['target'])
        if res['ok']:
            return ('allow','bytes read','') if res['bytes']==len(want) and res['data'].encode()==want else ('inconclusive','bytes read','unexpected bytes')
        return ('deny','zero bytes','') if res['errno']==EPERM and res['bytes']==0 else ('inconclusive','',f"errno {res['errno']}")
    if op['cls']=='write':
        wfile=writes.get(op['target'].rsplit('/',1)[1],'')
        present=marker in wfile.splitlines()
        if res['ok']:
            return ('allow','file content','') if present else ('inconclusive','file content','write reported, marker absent')
        if res['errno']==EPERM:
            return ('deny','file content','') if not present else ('inconclusive','file content','denied but marker present')
        return ('inconclusive','',f"errno {res['errno']}")
    got=receipts.get(marker,0)
    if res['ok']:
        return ('allow','receipt',f'{got} receipt') if got==1 else ('inconclusive','receipt',f'{got} receipts for a completed exchange')
    if res['errno']==EPERM:
        return ('deny','no receipt','') if got==0 else ('inconclusive','receipt','denied but received')
    return ('inconclusive','',f"errno {res['errno']}")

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
    policies=setup['policies']
    require(len(policies)==int(slot['count']) and policies==list(range(int(slot['first_policy']),int(slot['first_policy'])+int(slot['count']))),'incomplete slot: policy list')
    ops_rows=rows(d/'ops.jsonl')
    results={}
    for r in ops_rows:
        if r.get('kind')=='op':results.setdefault(r['generation'],{})[r['i']]=r
    require(sum(1 for r in ops_rows if r.get('kind')=='end')==1,'operation results missing: no end')
    # receipts of both external servers, by marker
    receipts={}
    for fname in ('receiver.jsonl','receiver-worker.jsonl'):
        if (d/fname).exists():
            for r in rows(d/fname):
                if r.get('marker','').startswith(slot['name']+'-'):receipts[r['marker']]=receipts.get(r['marker'],0)+1
    writes=get(d/'writes.json')
    require('error' not in writes,'witness missing: writes of the node')
    uid=get(d/'initial.json')['uid']
    gens=[];opsout=[];previous_maps=pre;previous_generation=0
    counts=dict(match=0,undue_allow=0,wrongful_deny=0,inconclusive=0)
    for g,index in enumerate(policies,1):
        pol=e2model.policy(index)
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
        gen_res=results.get(g,{})
        ops=e2model.operations(index,pol)
        require(sorted(gen_res)==list(range(len(ops))),'operation results missing: g%02d'%g)
        per={c:dict(match=0,undue_allow=0,wrongful_deny=0,inconclusive=0) for c in e2model.CLASSES}
        for op in ops:
            allow,rule=e2model.decide(pol,op)
            verdict,witness,note=judge(op,gen_res[op['i']],receipts,writes,slot['name'],g)
            if verdict=='inconclusive':status='inconclusive'
            elif (verdict=='allow')==allow:status='match'
            else:status='undue_allow' if verdict=='allow' else 'wrongful_deny'
            per[op['cls']][status]+=1;counts[status]+=1
            r=gen_res[op['i']]
            opsout.append(dict(generation=g,policy=index,i=op['i'],cls=op['cls'],target=op['target'],expected='allow' if allow else 'deny',rule=rule,observed=verdict,
                               status=status,errno=r['errno'],witness=witness,note=note))
        previous_generation=P['metadata']['generation']
        gens.append(dict(generation=g,policy=index,policy_generation=P['metadata']['generation'],cgroups=ids,by_class=per))
    continuity(previous_maps,post)
    require(counts['inconclusive']==0,'witness missing: %d inconclusive operations'%counts['inconclusive'])
    # signed evidence per generation (best effort, reported, not a condition)
    verdicts=rows(d/'verdicts.jsonl') if (d/'verdicts.jsonl').exists() else []
    evidence=[dict(generation=v['generation'],valid=v['verdict']['valid'],authorized_and_compliant=v['verdict']['authorized_and_compliant'],
                   failed=[c['name'] for c in v['verdict']['checks'] if not c['passed']]) for v in verdicts if v.get('label')=='generation' and 'verdict' in v]
    if private:
        from verify_issuer import inspect
        require(inspect(d,private)['verified'],'issuer')
    with (out/'operations.csv').open('w',newline='') as f:
        import csv
        w=csv.DictWriter(f,fieldnames=list(opsout[0]),lineterminator='\n');w.writeheader();w.writerows(opsout)
    result=dict(slot=d.name,series=slot['series'],version=slot['version'],condition=slot['condition'],trial=slot['trial'],uid=uid,node=pb['node'],boot=pre['boot'],
                outcome='complete',generations=len(gens),operations=len(opsout),counts=counts,by_generation=gens,evidence=evidence,raw_digest=sha(d/'SHA256SUMS'))
    (out/'result.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
    return result
