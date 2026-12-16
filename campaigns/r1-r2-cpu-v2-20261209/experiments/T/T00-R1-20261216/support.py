"""Shared map and TQ1 controls carried forward from P00-R3."""
import argparse,collections,copy,csv,datetime,hashlib,json,re,statistics,subprocess,sys,tempfile
from pathlib import Path
here=Path(__file__).resolve().parent
campaign=here.parents[2]
frozen=campaign/'protocol/T00-R1-20261216'
sys.path[:0]=[str(campaign/'scripts'),str(campaign/'qcpu/timing')]
from appraise_evidence import verify
from bounds import map_event,causal_window
from replay_private_clocks import summarize

def load(p):
    return json.loads(p.read_bytes())

def lines(p):
    return [json.loads(v) for v in p.read_bytes().splitlines()]

def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def changes(a,b,path=''):
    if a==b:return []
    if isinstance(a,dict) and isinstance(b,dict):
        return [v for k in sorted(a.keys()|b.keys()) for v in changes(a.get(k),b.get(k),path+'.'+k)]
    return [path]

def as_int(n):
    return int(n,0) if isinstance(n,str) else n

def fnv1a(path):
    value=14695981039346656037
    for byte in path.encode():
        value=((value^byte)*1099511628211)%(1<<64)
    return value

def map_check(snap,ids,port):
    data=snap['data']
    assert {'lsm_exec','lsm_file_open','lsm_connect'}==set(snap['hooks'])
    assert set(data['configs'])==ids
    configs=[[as_int(b) for b in data['configs'][i]['value']] for i in sorted(ids)]
    grants={};unrelated=set()
    for table in ('exec_rules','file_rules','net_rules'):
        entries=[r['formatted'] for r in data[table]]
        unrelated.update(str(r['key']['cgroup_id']) for r in entries if str(r['key']['cgroup_id']) not in ids)
        grants[table]=[r for r in entries if str(r['key']['cgroup_id']) in ids]
    normal=all(v==[1,0,0,0,0,0,0,0] for v in configs)
    normal=normal and all({str(r['key']['cgroup_id']) for r in rows}==ids and len(rows)==len(ids)
                          and all(r['value']['allow']==1 for r in rows) for rows in grants.values())
    normal=normal and all(r['key']['dest_port']==port and r['key']['dest_addr_v4']==503393290
                          for r in grants['net_rules'])
    for key,path in [('exec_rules','/bin/sleep'),('file_rules','/etc/hosts')]:
        normal=normal and all(r['key']['path_hash']==fnv1a(path) for r in grants[key])
    denied=all(v==[1,0,0,0,0,0,1,0] for v in configs) and not any(grants.values())
    return normal,denied,unrelated

def timestamps(d,events):
    setup=load(d/'setup.json')
    boot=setup['worker_boot']
    samples=lines(d/'anchors.jsonl')
    report=summarize(dict(reference='pilot',observations=[dict(node='worker',samples=samples,
                      workload_created_before_probes=True,workload_created_after_probes=True)]))['nodes']['worker']
    anchors=[(r[t]['monotonic_ns'],causal_window(r),boot) for r in samples if r['status']=='observed' for t in ('t2','t3')]
    measures=[]
    def add(label,x,y):
        a=map_event(x,anchors,boot);b=map_event(y,anchors,boot)
        left,right=(a[0],b[1]) if a and b else (None,None)
        width=right-left if a and b else None
        measures.append(dict(slot=d.name,event=label,worker_earliest_ns=x,worker_latest_ns=y,
                             pilot_lower_ns=left,pilot_upper_ns=right,width_ns=width,
                             usable_50ms=width is not None and 0<=width<=50_000_000))
    for label,x,y in events:add(label,x,y)
    return measures,report

def digest(value,canonical=True):
    return hashlib.sha256(json.dumps(value,sort_keys=canonical,separators=(',',':')).encode()).hexdigest()

def hashes(d):
    # The fixture contains ASCII strings, integers, lists and objects only.
    # Preserve Go declaration order for the raw payload, sort for canonical hashes.
    p=load(d/'P-before.json')['spec']
    b=p['binding']
    issued=int(b['decisionNonce'])//10**9
    payload=dict(decision_id=b['decisionID'],decision_version=b['decisionVersion'],
        decision_epoch=b['decisionEpoch'],decision_nonce=b['decisionNonce'],
        pod_uid=b['podUID'],pod_spec_hash=b['podSpecHash'],image_digest=b['imageDigest'],
        model_digest=b['modelDigest'],node_identity=b['nodeIdentity'],runtime_class=b['runtimeClass'],
        evidence_hash='test-evidence-hash',policy_hash='test-policy-hash',issued_at=issued,expires_at=issued+360,
        exec_policy_request=dict(enforcement_mode='enforce',default_action='deny',allowed_exec_paths=['/bin/sleep']),
        file_policy_request=dict(default_action='deny',allowed_file_paths=['/etc/hosts']),
        network_policy_request=dict(default_action='deny',allowed_cidrs=['10.44.1.30/32'],allowed_ports=[load(d/'setup.json')['port']]))
    issuer=load(d/'issuer.json')
    # Nonce and issuance are two consecutive calls to the issuer clock.
    if digest(payload,False)!=issuer['payload_sha256']:
        payload['issued_at']+=1
        payload['expires_at']+=1
    assert digest(payload,False)==issuer['payload_sha256'],d
    decision=digest(payload)
    policy=digest({k:v for k,v in p.items() if k!='derivation'})
    assert decision==p['derivation']['decisionHash'] and policy==p['derivation']['policyHash']
    for label in ['before','after'] if (d/'T-after.json').exists() else ['before']:
        report=load(d/('T-'+label+'.json'))['status']
        assert report['decisionHash']==decision and report['policyHash']==policy
    return decision,policy
