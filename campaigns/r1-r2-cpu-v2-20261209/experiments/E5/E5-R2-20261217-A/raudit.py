"""Audit of one E5 slot (one application, one Pod, one signed decision with the frozen policy of the application). Offline, deterministic, public observations only.

  integrity   the slot is complete; the agent and the Pods did not change; the policy applied is the frozen policy of the application (signed decision 1, rule tables of the
              kernel equal to what the policy implies, before and after the load); the policy was active BEFORE the application and its load were started; the product of the
              load is judged again from the recorded outputs and agrees with the pilot; the agent saw operations of the Pod (its counters are not empty).
  results     the task succeeded or not (e5apps.judge), the counters of the agent for the Pod (allowed and refused operations per class), the refusals (false refusals: every
              operation of a validation run is legitimate by construction), the number of commands and their durations.

A native diagnostic run has no policy and no counters: only the task is judged."""
import csv,datetime,json,statistics,subprocess as sp
from pathlib import Path
from policy_s import require,get,rows,sha,clean_snapshot,continuity,ID
import rcfg,e5model,e5apps
here=Path(__file__).resolve().parent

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


def counters(status):
    b=status['behavior']
    keys=('execAllowed','execDenied','fileOpenAllowed','fileOpenDenied','connectAllowed','connectDenied','deviceAccessAllowed','deviceAccessDenied')
    return {k:int(b.get(k,0)) for k in keys}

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
    if (d/'pod-before-load.json').exists():
        lb,la=get(d/'pod-before-load.json'),get(d/'pod-after-load.json')
        require(not la.get('unavailable') and lb==la,'pod changed during the slot')
    pre=get(d/'before.json');post=get(d/'after.json');stable=get(d/'after-stable.json')
    clean_snapshot(pre);clean_snapshot(post);clean_snapshot(stable)
    pod=int(setup['pod']);name=slot['name']
    app,run=e5model.slot(pod)
    require(setup['app']==app and setup['run']==run and setup['name']==name,'incomplete slot: setup differs from the plan')
    require(setup['model_digest']==e5model.digest(),'rule tables differ from the policy: the frozen model is not the one of the slot')
    policy_on=run!='native'
    require(setup['policy']==policy_on,'incomplete slot: policy flag')
    uid=get(d/'initial.json')['uid']
    ops=rows(d/'ops.jsonl')
    cmds=[r for r in ops if r.get('kind')=='cmd'];tasks=[r for r in ops if r.get('kind')=='task'];active=[r for r in ops if r.get('kind')=='policy_active']
    servers=[r for r in ops if r.get('kind')=='server']
    require(len(tasks)==1 and len(active)==(1 if policy_on else 0) and len(servers)==(1 if e5apps.start(app) else 0),'operation results missing: records')
    require([r['n'] for r in cmds]==sorted(r['n'] for r in cmds) and all((d/('cmd-%02d.out'%r['n'])).is_file() and (d/('cmd-%02d.err'%r['n'])).is_file() for r in cmds),'operation results missing: command outputs')
    t=tasks[0]
    if policy_on:
        # the policy was active before the application and the load were started, and before every command except the native preparation
        act=active[0]['mono']
        late=[r for r in cmds+servers if r.get('label')!='prepare' and r['start_mono']<=act]
        require(not late,'generation not active: a command started before the policy was active')
    # the product of the load, judged again from the recorded outputs
    load=next(r for r in cmds if r['n']==t['load_n'])
    so=(d/('cmd-%02d.out'%load['n'])).read_bytes().decode('utf8','replace');se=(d/('cmd-%02d.err'%load['n'])).read_bytes().decode('utf8','replace')
    ok,facts=e5apps.judge(app,run,load['rc'],so,se)
    verify=None
    v=e5apps.verify(app)
    if v:
        vc=[r for r in cmds if r.get('label')=='verify']
        require(len(vc)==1,'operation results missing: verification command')
        vo=(d/('cmd-%02d.out'%vc[0]['n'])).read_bytes().decode('utf8','replace')
        vok,verify=e5apps.judge_verify(app,vc[0]['rc'],vo);ok=ok and vok
    require(ok==t['success'] and facts==t['facts'] and verify==t['verify'],'operation results missing: the judgement of the load differs from the pilot')
    if e5apps.start(app):
        require(t['server_alive'] is True or not ok,'operation results missing: server stopped during the load')
    result=dict(app=app,run=run,slot=slot['slot'],name=name,policy=policy_on,success=ok,facts=facts,verify=verify,
                commands=len(cmds),load_seconds=round((load['end_mono']-load['start_mono'])/1e9,1),boot=pre['boot'],outcome='complete')
    if policy_on:
        pol=e5model.policy(app)
        P0=get(d/'P-start.json');s0=P0['status']
        require(P0['spec']['binding']['podUID']==uid and P0['spec']['binding']['decisionVersion']==1 and P0['spec']['enforcementMode']=='enforce'
                and s0['appliedPolicyGeneration']==P0['metadata']['generation'] and s0.get('decision')=='active' and s0.get('verificationStatus')=='Verified','generation not active: start')
        require(policy_matches(P0,pol),'rule tables differ from the policy: applied policy at start')
        ids=s0['appliedCgroupIDs']
        exp_rules,exp_configs=expected_tables(pol,ids)
        m0=get(d/'maps-start.json');continuity(pre,m0)
        o0=observed_tables(m0,ids)
        require(o0==(exp_rules,exp_configs),'rule tables differ from the policy: kernel maps at start')
        m1=get(d/'maps-end.json');continuity(m0,m1)
        require(observed_tables(m1,ids)==(exp_rules,exp_configs),'rule tables differ from the policy: kernel maps at the end')
        PF=get(d/'P-final.json')
        require(not PF.get('absent') and PF['metadata']['generation']==P0['metadata']['generation'] and PF['status']['appliedPolicyGeneration']==P0['metadata']['generation'],'generation not active: the policy changed during the slot')
        T=get(d/'T-last.json')['status']
        require(T['podUID']==uid and T['policyGeneration']==P0['metadata']['generation'],'witness missing: final report of another pod or generation')
        ev=[json.loads(l) for l in (d/'evidence.jsonl').read_bytes().splitlines() if l.startswith(b'{')]
        obj=[e['object']['status'] for e in ev if e.get('object') and e['object'].get('status',{}).get('podUID')==uid and e['object']['status'].get('policyGeneration')==P0['metadata']['generation']]
        # The counters are cumulative. The report that the agent emits when the Pod disappears can be empty, so the figures are the field-wise maximum over the signed reports
        # of the Pod, and at least one report must have been signed after the end of the load (its heartbeat has a resolution of one second).
        allc=[counters(o) for o in obj]+[counters(T)]
        c={k:max(x[k] for x in allc) for k in allc[0]}
        load_end_utc=load['start_utc']+(load['end_mono']-load['start_mono'])
        beats=[datetime.datetime.fromisoformat(o['lastHeartbeat'].replace('Z','+00:00')).timestamp()*1e9 for o in obj if o.get('lastHeartbeat')]
        require(beats and max(beats)+1e9>=load_end_utc,'witness missing: no signed report after the end of the load')
        dropped=sum(int(o.get('eventsDroppedSinceLastEvidence',0) or 0) for o in obj+[T])
        require(c['execAllowed']>0,'witness missing: the agent counted no operation of the Pod')
        refusals={k:v for k,v in c.items() if k.endswith('Denied')}
        result.update(counters=c,refusals=sum(refusals.values()),refusals_by_class=refusals,events_dropped=dropped,reports=len(obj),conformance=T.get('conformance'),
                      policy=dict(exec_allowed=pol['exec']['allowed'],net_allowed=pol['net']['allowed_cidrs'],net_ports=pol['net']['allowed_ports'],file_denied=pol['file']['denied']))
    (out/'result.json').write_text(json.dumps(result,indent=1,sort_keys=True)+'\n')
    return result
