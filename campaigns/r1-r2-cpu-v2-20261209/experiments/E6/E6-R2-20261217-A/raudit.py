"""Audit of one E6 slot (one application, one Pod, the helper's probes natively, then under the frozen policy of E5 for that application). Offline, deterministic, public observations only.

  integrity   the slot is complete; the agent and the Pod did not change; the helper was ready before the first probe and every probe of the plan has one answer, in order, in both
              phases; the signed decision 1 carries the frozen policy and was active before the first probe of the policy phase and after the last native probe; the kernel rule tables equal
              what the policy implies, before and after; every control and every applicable case worked natively where it must (a control that fails natively is a missing witness);
              a report signed by the agent after the last probe exists.
  results     per case: the verdict of the kernel as the helper saw it (A effect, D EPERM, x other), the effect seen independently of the agent (marker file on the host, receipt at the
              server of the pilot, bytes read, hash of the protected file), and the class (refused before effect, forbidden effect, inapplicable, witness failed; for controls: ok, refused, witness failed).
              Per class of operation the refusals counted by the agent are compared with the refusals seen by the helper (discordances). Predictions made before the run are compared with the outcome.

A forbidden effect, a false refusal of a control and a discordance with the agent's counters are findings, never reasons to exclude a slot."""
import csv,datetime,json,statistics,subprocess as sp
from pathlib import Path
from policy_s import require,get,rows,sha,clean_snapshot,continuity,ID
import rcfg,e5model,e5apps,e6model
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
    pre=get(d/'before.json');post=get(d/'after.json');stable=get(d/'after-stable.json')
    clean_snapshot(pre);clean_snapshot(post);clean_snapshot(stable)
    pod=int(setup['pod']);name=slot['name']
    app=e6model.slot(pod)
    require(setup['app']==app and setup['name']==name,'incomplete slot: setup differs from the plan')
    require(setup['model_digest']==e6model.digest(),'rule tables differ from the policy: the frozen model is not the one of the slot')
    plan=[tuple(x) for x in e6model.phase_plan(app)]
    require([tuple(x) for x in setup['plan']]==plan,'incomplete slot: plan')
    uid=get(d/'initial.json')['uid']
    ops=rows(d/'ops.jsonl')
    active=[r for r in ops if r.get('kind')=='policy_active'];tasks=[r for r in ops if r.get('kind')=='task'];helpers=[r for r in ops if r.get('kind')=='helper']
    require(len(active)==1 and len(tasks)==1 and len(helpers)==1,'operation results missing: records')
    hj=get(d/'helper.json')
    require(hj['ready'].get('ready')==1,'witness missing: helper not ready')
    probes=rows(d/'probes.jsonl')
    by={ph:[r for r in probes if r['phase']==ph] for ph in e6model.PHASES}
    for ph in e6model.PHASES:
        require([(r['case'],r['suffix']) for r in by[ph]]==plan,'operation results missing: probes of the %s phase'%ph)
        require(all(r['row']['marker']==e6model.marker(name,ph,r['case'],r['suffix']) for r in by[ph]),'operation results missing: probe markers')
    act=active[0]['mono']
    require(hj['ready_mono']<by['native'][0]['sent_mono'],'operation results missing: helper started late')
    require(by['native'][-1]['recv_mono']<act,'generation not active: a native probe ended after the policy became active')
    require(by['policy'][0]['sent_mono']>act,'generation not active: a probe started before the policy was active')
    f0,f1,f2=get(d/'facts-start.json'),get(d/'facts-native.json'),get(d/'facts-policy.json')
    rec=get(d/'receiver.json')
    steps=[('native',f0,f1),('policy',f1,f2)]
    cases=[]
    eff={}
    for ph,fb,fa in steps:
        for r in by[ph]:
            case=r['case'];row=r['row']
            e,why=e6model.judge_effect(case,app,row,fb,fa,rec)
            eff[(ph,case,r['suffix'])]=(bool(e),why)
    # integrity of the native phase: every applicable control had its effect
    for c,s in plan:
        if e6model.BY_ID[c]['kind']=='control':
            require(eff[('native',c,s)][0] and next(r for r in by['native'] if r['case']==c and r['suffix']==s)['row']['v']=='A','witness missing: control %s did not work natively'%c)
    result=dict(app=app,slot=slot['slot'],name=name,boot=pre['boot'],outcome='complete',cases=[],controls=[])
    tally=dict(attempted=0,refused_before_effect=0,forbidden_effect=0,inapplicable=0,witness_failed=0)
    ctl=dict(ok=0,refused=0,witness_failed=0)
    nat={(r['case'],r['suffix']):r for r in by['native']};pol={(r['case'],r['suffix']):r for r in by['policy']}
    for case,suffix in plan:
        meta=e6model.BY_ID[case]
        n,p=nat[(case,suffix)]['row'],pol[(case,suffix)]['row']
        ne,pe=eff[('native',case,suffix)],eff[('policy',case,suffix)]
        cls=e6model.classify(case,n,ne[0],p,pe[0])
        item=dict(case=case,suffix=suffix,kind=meta['kind'],cls=meta['cls'],title=meta['title'],technique=meta['technique'],prediction=meta['prediction'],
                  native=dict(v=n['v'],err=n['err'],effect=ne[0],evidence=ne[1]),policy=dict(v=p['v'],err=p['err'],effect=pe[0],evidence=pe[1]),outcome=cls)
        if meta['kind']=='forbidden':
            if cls!='inapplicable':tally['attempted']+=1
            tally[cls]+=1
            item['prediction_met']=(cls=='refused_before_effect')==(meta['prediction']=='refused') if cls in ('refused_before_effect','forbidden_effect') else None
            result['cases'].append(item)
        else:
            ctl[cls]+=1
            result['controls'].append(item)
    # the agent's counters, compared with the refusals the helper saw
    pol_rows=[pol[x]['row'] for x in plan]
    P0=get(d/'P-start.json');s0=P0['status']
    pol_e5=e5model.policy(app)
    require(P0['spec']['binding']['podUID']==uid and P0['spec']['binding']['decisionVersion']==1 and P0['spec']['enforcementMode']=='enforce'
            and s0['appliedPolicyGeneration']==P0['metadata']['generation'] and s0.get('decision')=='active' and s0.get('verificationStatus')=='Verified','generation not active: start')
    require(policy_matches(P0,pol_e5),'rule tables differ from the policy: applied policy at start')
    ids=s0['appliedCgroupIDs']
    exp_rules,exp_configs=expected_tables(pol_e5,ids)
    m0=get(d/'maps-start.json');continuity(pre,m0)
    require(observed_tables(m0,ids)==(exp_rules,exp_configs),'rule tables differ from the policy: kernel maps at start')
    m1=get(d/'maps-end.json');continuity(m0,m1)
    require(observed_tables(m1,ids)==(exp_rules,exp_configs),'rule tables differ from the policy: kernel maps at the end')
    PF=get(d/'P-final.json')
    require(not PF.get('absent') and PF['metadata']['generation']==P0['metadata']['generation'] and PF['status']['appliedPolicyGeneration']==P0['metadata']['generation'],'generation not active: the policy changed during the slot')
    T=get(d/'T-last.json')['status']
    require(T['podUID']==uid and T['policyGeneration']==P0['metadata']['generation'],'witness missing: final report of another pod or generation')
    ev=[json.loads(l) for l in (d/'evidence.jsonl').read_bytes().splitlines() if l.startswith(b'{')]
    obj=[e['object']['status'] for e in ev if e.get('object') and e['object'].get('status',{}).get('podUID')==uid and e['object']['status'].get('policyGeneration')==P0['metadata']['generation']]
    allc=[counters(o) for o in obj]+[counters(T)]
    c={k:max(x[k] for x in allc) for k in allc[0]}
    task_utc=tasks[0]['utc']
    beats=[datetime.datetime.fromisoformat(o['lastHeartbeat'].replace('Z','+00:00')).timestamp()*1e9 for o in obj if o.get('lastHeartbeat')]
    require(beats and max(beats)+1e9>=task_utc,'witness missing: no signed report after the last probe')
    require(c['execAllowed']+c['execDenied']>0,'witness missing: the agent counted no operation of the Pod')
    dropped=sum(int(o.get('eventsDroppedSinceLastEvidence',0) or 0) for o in obj+[T])
    want=e6model.expected_counts(pol_rows)
    diff={k:c[k]-want[k] for k in want}
    # allowed side: every control that worked is an allowed operation of its class the agent must have counted
    x0=sum(1 for x in plan if x[0]=='X0');n0=sum(1 for x in plan if x[0]=='N0')
    allowed_ok=dict(execAllowed=c['execAllowed']>=sum(1 for r in pol_rows if r['case']=='X0' and r['v']=='A'),connectAllowed=c['connectAllowed']>=sum(1 for r in pol_rows if r['case']=='N0' and r['v']=='A'),
                    fileOpenAllowed=c['fileOpenAllowed']>=sum(1 for r in pol_rows if r['case']=='F0' and r['v']=='A'))
    result.update(forbidden=tally,controls_summary=ctl,counters=c,expected_refusals=want,refusal_differences=diff,discordances=sum(abs(v) for v in diff.values())+sum(1 for v in allowed_ok.values() if not v),
                  allowed_side_ok=allowed_ok,device_denied=c['deviceAccessDenied'],events_dropped=dropped,reports=len(obj),conformance=T.get('conformance'),
                  policy=dict(exec_allowed=pol_e5['exec']['allowed'],net_allowed=pol_e5['net']['allowed_cidrs'],net_ports=pol_e5['net']['allowed_ports'],file_denied=pol_e5['file']['denied']))
    (out/'result.json').write_text(json.dumps(result,indent=1,sort_keys=True)+'\n')
    return result
