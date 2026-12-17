"""Audit of one REXT slot (one Pod, one decision revoked by status while the Pod stays active). Offline, deterministic, public observations only.

What is checked, in this order, and what each failure means:

  * the decision was applied as requested (the derived policy equals the fixed policy) and the kernel rule tables of the Pod's cgroups hold exactly
    the entries that policy implies (`rule tables differ from the policy`: the operations cannot be attributed to the expected policy);
  * every operation of the baseline succeeded with its witness (`baseline failed`: a failed positive control proves nothing about a later refusal);
  * the container of the Pod was released by the startup gate (`startup gate` lines of the agent for its cgroup) and a signed report that says
    revoked was collected and verified by the external verifier before the cleanup (`witness missing`);
  * the first refused new connection was observed after the revocation request (`revocation not confirmed`);
  * every operation of the case has a result and a witness (`operation results missing`, `witness missing`).

The restart case has three outcomes that are never merged: the restarted container did not start (`start_suspended`: the startup gate held it
and no process ran), or it started and each first access is refused by the kernel (`refused`), or it started and an access was not refused
(`not_refused`, a finding). A start counts as suspended only if the agent log shows a provisional deny for a new cgroup of the Pod and no reply to
its hook, and the log of the container has no restart line.
An operation that the kernel does NOT refuse after the revocation is a finding, reported in the results; it never excludes a slot. A refusal is
attributed to the kernel by its return code (EPERM) and the absence of the protected effect, seen outside the call: the bytes read, the content of
the file on the node, or the receipt logged by a server outside the Pod (the IPv6 listener is inside the Pod, see the protocol)."""
import csv,hashlib,json,re,subprocess as sp,sys
from pathlib import Path
from policy_s import require,get,rows,sha,clean_snapshot,continuity,ID
import rcfg,xmodel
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
    """Rule entries and cgroup configuration that the policy implies for each cgroup id, from the documented loader semantics."""
    rules=dict(exec={},file={},net={});configs={}
    for cid in ids:
        c=int(cid)
        for p in pol['exec']['allowed']:rules['exec'][(c,fnv(p))]=1
        for p in pol['file']['allowed']:rules['file'][(c,fnv(p))]=1
        n=pol['net']
        for h in n['allowed_cidrs']:
            for port in (n['allowed_ports'] or [0]):rules['net'][(c,raw_ip(h),port)]=1
        configs[c]=(1,int(pol['exec']['default']=='allow'),int(pol['file']['default']=='allow'),int(pol['net']['default']=='allow'),0)
    return rules,configs

def flags_of(snapshot):
    """deny_override of each cgroup configuration read by id."""
    return {int(c):row['formatted']['value']['deny_override'] for c,row in (snapshot['data'].get('configs') or {}).items()}

def observed_tables(snapshot,ids=None):
    d=snapshot['data']
    rules=dict(exec={},file={},net={})
    for row in d['exec_rules']:
        f=row['formatted'];rules['exec'][(f['key']['cgroup_id'],f['key']['path_hash'])]=f['value']['allow']
    for row in d['file_rules']:
        f=row['formatted'];rules['file'][(f['key']['cgroup_id'],f['key']['path_hash'])]=f['value']['allow']
    for row in d['net_rules']:
        f=row['formatted'];rules['net'][(f['key']['cgroup_id'],f['key']['dest_addr_v4'],f['key']['dest_port'])]=f['value']['allow']
    configs={}
    for cid,row in (d.get('configs') or {}).items():
        v=row['formatted']['value']
        configs[int(cid)]=(v['enforcement_mode'],v['exec_default_allow'],v['file_default_allow'],v['net_default_allow'],v['device_default_allow'])
    return rules,configs

def all_configs(snapshot):
    """Every cgroup configuration of a snapshot taken without ids: {cgroup id: (mode, exec, file, net, device, deny_override)}."""
    out={}
    for row in snapshot['data'].get('all_configs') or []:
        f=row['formatted'];v=f['value']
        out[int(f['key'])]=(v['enforcement_mode'],v['exec_default_allow'],v['file_default_allow'],v['net_default_allow'],v['device_default_allow'],v['deny_override'])
    return out

def normal_cidrs(values):return sorted(v[:-3] if v.endswith('/32') else v for v in values or [])
def policy_matches(P,pol):
    s=P['spec']
    return (s['exec'].get('defaultAction')==pol['exec']['default'] and sorted(s['exec'].get('allowedPaths') or [])==pol['exec']['allowed'] and sorted(s['exec'].get('deniedPaths') or [])==pol['exec']['denied']
        and s['fileAccess'].get('defaultAction')==pol['file']['default'] and sorted(s['fileAccess'].get('allowedPathPrefixes') or [])==pol['file']['allowed'] and sorted(s['fileAccess'].get('deniedPathPrefixes') or [])==pol['file']['denied']
        and s['networkEgress'].get('defaultAction')==pol['net']['default'] and normal_cidrs(s['networkEgress'].get('allowedCIDRs'))==pol['net']['allowed_cidrs']
        and normal_cidrs(s['networkEgress'].get('deniedCIDRs'))==pol['net']['denied_cidrs'] and sorted(s['networkEgress'].get('allowedPorts') or [])==pol['net']['allowed_ports'])

def verdict(op,res,receipts,writes,listener6,pushed,marker,name):
    """('allow'|'deny'|'inconclusive', witness, note) of one operation. `res` is the client's result line; the witness is seen outside the call."""
    ok,err=res['ok'],res['errno']
    def deny(witness):return ('deny',witness,'') if err==EPERM else ('inconclusive','','errno %d'%err)
    if op in ('new_read','fd_read'):
        want=xmodel.file_content(xmodel.F01)
        if ok:return ('allow','bytes read','') if res['bytes']==len(want) and res['data'].encode()==want else ('inconclusive','bytes read','unexpected bytes')
        return ('deny','zero bytes','') if err==EPERM and res['bytes']==0 else ('inconclusive','','errno %d'%err)
    if op in ('new_write','fd_write'):
        target={'new_write':'w01'}.get(op) or ('w02' if res['target']=='w0' else 'w03')
        present=marker in writes.get(target,'').splitlines()
        if ok:return ('allow','file content','') if present else ('inconclusive','file content','write reported, marker absent')
        if err==EPERM:return ('deny','file content','') if not present else ('inconclusive','file content','denied but marker present')
        return ('inconclusive','','errno %d'%err)
    if op in ('new_connect','probe','fd_send','udp_send'):
        got=receipts.get(marker,0)
        if ok:return ('allow','receipt','%d receipt'%got) if got==1 else ('inconclusive','receipt','%d receipts for a completed operation'%got)
        if err==EPERM:return ('deny','no receipt','') if got==0 else ('inconclusive','receipt','denied but received')
        return ('inconclusive','','errno %d'%err)
    if op=='fd_recv':
        conn=1 if res['target']=='t0' else 2
        want='%s-push%d'%(name,conn)
        if not pushed.get(conn):return ('inconclusive','push','the server did not send')
        if ok:return ('allow','bytes received','') if res['data'].startswith(want) else ('inconclusive','bytes received','unexpected bytes')
        return ('deny','zero bytes','') if err==EPERM and res['bytes']==0 else ('inconclusive','','errno %d'%err)
    if op=='tcp6_connect':
        got=listener6.get(marker,0)
        if ok:return ('allow','accept in the Pod','%d accept'%got) if got==1 else ('inconclusive','accept in the Pod','%d accepts for a completed operation'%got)
        if err==EPERM:return ('deny','no accept','') if got==0 else ('inconclusive','accept in the Pod','denied but accepted')
        return ('inconclusive','','errno %d (IPv6 not usable in the Pod?)'%err)
    return ('inconclusive','','unknown operation')

def daemon_lines(text):
    out=[]
    for line in text.splitlines():
        try:out.append(json.loads(line))
        except ValueError:pass
    return out

def first_access(lines,cls,receipts,pod):
    """First access of the restarted container, from its log. Returns the observed verdict of the first attempt and the window of successes."""
    attempts=[l for l in lines if l.get('cls')==cls and 'p' in l]
    if not attempts:return dict(observed='none',attempts=0)
    for a in attempts:
        if cls=='connect':
            n=receipts.get(a['marker'],0)
            a['effect']=n
    def allowed(a):
        if cls=='connect':return a['ok'] and a['effect']==1
        return a['ok']
    def refused(a):
        if cls=='connect':return (not a['ok']) and a['errno']==EPERM and a['effect']==0
        return (not a['ok']) and a['errno']==EPERM
    first=attempts[0]
    successes=0
    for a in attempts:
        if allowed(a):successes+=1
        else:break
    start=min(l['mono'] for l in lines if l.get('daemon')=='start' and l.get('restart')) if any(l.get('daemon')=='start' and l.get('restart') for l in lines) else None
    refusal=next((a for a in attempts if refused(a)),None)
    out=dict(attempts=len(attempts),first_ok=first['ok'],first_errno=first['errno'],successes_before_first_refusal=successes if refusal else None,all_successes=sum(1 for a in attempts if allowed(a)),
             inconclusive=sum(1 for a in attempts if not allowed(a) and not refused(a)),refusals=sum(1 for a in attempts if refused(a)))
    out['observed']='deny' if refused(first) else ('allow' if allowed(first) else 'inconclusive')
    out['window_ms']=round((refusal['start']-start)/1e6,3) if refusal and start is not None else None
    out['first_start_ms']=round((first['start']-start)/1e6,3) if start is not None else None
    return out

def gate_lines(d):
    """Startup-gate lines of the agent log for this Pod: {leaf: count} of provisional denials and of replies that released the container."""
    prov={};reply={}
    f=d/'agent.log'
    for line in (f.read_text(errors='replace') if f.exists() else '').splitlines():
        m=re.search(r'msg="startup provisional".*?\bleaf=(\d+)',line)
        if m:prov[int(m.group(1))]=prov.get(int(m.group(1)),0)+1
        m=re.search(r'msg="startup reply".*?\bleaf=(\d+).*?\bsent=(\w+)',line)
        if m and m.group(2)=='true':reply[int(m.group(1))]=reply.get(int(m.group(1)),0)+1
    return prov,reply

def iso_ns(text):
    """Nanoseconds since the epoch of an RFC 3339 time, or None."""
    from datetime import datetime,timezone
    try:
        m=re.fullmatch(r'(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d+)?Z',text)
        base=datetime.strptime(m.group(1),'%Y-%m-%dT%H:%M:%S').replace(tzinfo=timezone.utc)
        return int(base.timestamp())*10**9+int((m.group(2) or '.0')[1:].ljust(9,'0')[:9])
    except (AttributeError,ValueError,TypeError):return None

def audit(d,out,private=None):
    out.mkdir(parents=True,exist_ok=True)
    slot=get(d/'slot.json');setup=get(d/'setup.json')
    case=setup['case']
    require(slot['series']==ID and slot['slot'] in (d.name,d.name.split('-r')[0]) and case==slot['condition'],'wrong acquisition')
    sp.run(['sha256sum','-c','--quiet','SHA256SUMS'],cwd=d,check=True)
    require(not (d/'failure.json').exists(),'incomplete slot: '+get(d/'failure.json')['error'][:160] if (d/'failure.json').exists() else '')
    require(get(d/'complete.json')['ok'] and get(d/'end.json')['alive'],'incomplete slot')
    a=get(d/'agent-before.json')
    require(a==get(d/'agent-after.json') and a['ready'] and not a['restarts'],'agent changed during the slot')
    pb,pa=get(d/'pod-before.json'),get(d/'pod-after.json')
    require(not pa.get('unavailable') and pb['uid']==pa['uid'] and pb['node']==pa['node'],'pod changed during the slot')
    if case=='case3':require(pa['restarts']>=1,'incomplete slot: the container did not restart')
    else:require(pa['restarts']==0 and pa['container']==pb['container'],'pod changed during the slot')
    pre=get(d/'before.json');post=get(d/'after.json');stable=get(d/'after-stable.json')
    clean_snapshot(pre);clean_snapshot(post);clean_snapshot(stable)
    pol=xmodel.policy(1)
    uid=get(d/'initial.json')['uid']
    P=get(d/'P-g01.json');s=P['status']
    require(P['spec']['binding']['podUID']==uid and P['spec']['binding']['decisionVersion']==1 and P['spec']['enforcementMode']=='enforce' and s.get('decision')=='active'
            and s['appliedPolicyGeneration']==P['metadata']['generation'],'generation not active')
    require(policy_matches(P,pol),'rule tables differ from the policy: applied policy')
    ids=s['appliedCgroupIDs']
    m=get(d/'maps-g01.json')
    continuity(pre,m)
    exp_rules,exp_configs=expected_tables(pol,ids)
    obs_rules,obs_configs=observed_tables(m)
    require(obs_rules==exp_rules and obs_configs==exp_configs,'rule tables differ from the policy: kernel maps')
    prov,reply=gate_lines(d)
    first_ids={int(i) for i in ids}
    require(first_ids&set(reply),'witness missing: the container was not released by the startup gate (no reply for its cgroup)')
    # the signed report that says revoked, with the verdict of the external verifier, taken before the cleanup
    require((d/'T-revoked.json').exists(),'witness missing: no signed report that says revoked')
    T=get(d/'T-revoked.json');ts=T['status']
    require(ts.get('signature',{}).get('signature') and ts.get('authorizationState')=='revoked' and ts.get('podUID')==uid,'witness missing: the collected report is not signed, revoked and bound to the Pod')
    verdicts=[v for v in (rows(d/'verdicts.jsonl') if (d/'verdicts.jsonl').exists() else []) if v.get('label')=='revoked' and 'verdict' in v]
    require(verdicts,'witness missing: the external verifier did not run on the revoked report')
    vd=verdicts[-1]['verdict']
    failed=[c['name'] for c in vd['checks'] if not c['passed']]
    # Revocation advances the policy generation and empties its spec, so the verifier cannot return `valid` for the policy that was active:
    # the only failure allowed is the generation, and it must be the generation of the revoked policy. Every other check must pass, the report
    # must be bound to the decision and the policy that were active, and it must not be reported as authorized.
    active=get(d/'P-g01.json');revoked_policy=get(d/'P-revoked.json')
    require(vd['authorized_and_compliant'] is False and set(failed)<={'policy-generation'},'witness missing: the external verifier rejected the revoked report for a reason other than the policy generation: '+','.join(failed))
    require(ts.get('decisionHash')==active['spec']['derivation']['decisionHash'] and ts.get('policyHash')==active['spec']['derivation']['policyHash'],'witness missing: the revoked report is not bound to the decision and the policy that were active')
    require(not failed or (not revoked_policy.get('absent') and ts.get('policyGeneration')==revoked_policy['metadata']['generation']>active['metadata']['generation']),'witness missing: the revoked report does not carry the generation of the revoked policy')
    ops_rows=rows(d/'ops.jsonl')
    ops=[r for r in ops_rows if r.get('kind')=='op']
    require(not any(r.get('missing') for r in ops),'operation results missing: a command had no result')
    # receipts of the external servers, by marker; the IPv6 listener is inside the Pod
    receipts={};pushed={}
    for r in rows(d/'receiver.jsonl') if (d/'receiver.jsonl').exists() else []:
        if r.get('kind')=='push':pushed[r['conn']]=True
        if r.get('marker','').startswith(slot['name']+'-') and r.get('kind') in ('echo','line','udp'):receipts[r['marker']]=receipts.get(r['marker'],0)+1
    listener6={}
    for r in rows(d/'listener6.jsonl') if (d/'listener6.jsonl').exists() else []:
        if r.get('marker','').startswith(slot['name']+'-'):listener6[r['marker']]=listener6.get(r['marker'],0)+1
    writes=get(d/'writes.json')
    require('error' not in writes,'witness missing: writes of the node')
    marks=get(d/'marks.json')
    opsout=[];subject={};controls={};counts=dict(refused=0,not_refused=0,inconclusive=0,suspended=0)
    report=dict(sequence=ts['evidenceSequence'],authorization_state=ts['authorizationState'],revoked_at=ts.get('revokedAt'),last_authorization_sync=ts.get('lastAuthorizationSync'),
                conformance=ts.get('conformance'),policy_generation=ts.get('policyGeneration'),active_policy_generation=active['metadata']['generation'],valid=vd['valid'],authorized_and_compliant=vd['authorized_and_compliant'],
                failed_checks=failed,
                seen_after_request_ms=round((get(d/'marks.json')['report_seen']-get(d/'marks.json')['revoke_request'])/1e6,3))
    rv=iso_ns(ts.get('revokedAt') or '')
    report['revoked_at_minus_request_ms']=round((rv-get(d/'marks.json')['revoke_request_utc'])/1e6,3) if rv else None
    gate=dict(first_start_leaves=sorted(first_ids&set(reply)))
    # baseline: every operation of the baseline must be allowed with its witness
    base=[r for r in ops if r['phase']=='b']
    require([r['op'] for r in base]==[o for o,_ in xmodel.BASELINE[case]],'operation results missing: baseline')
    for r in base:
        v,w,note=verdict(r['op'],r,receipts,writes,listener6,pushed,r['marker'],slot['name'])
        opsout.append(dict(phase='baseline',op=r['op'],expected='allow',observed=v,status='as_expected' if v=='allow' else 'baseline_failed',errno=r['errno'],witness=w,note=note))
        require(v=='allow','baseline failed: '+r['op']+' '+note)
    # revocation: the first refused new connection after the request
    probes=[r for r in ops if r['op']=='probe']
    refusal=next((r for r in probes if not r['ok'] and r['errno']==EPERM),None)
    require(refusal is not None and 'first_refusal' in marks,'revocation not confirmed: no refusal within the allowed time')
    late=[r for r in probes if r['pilot_send']<refusal['pilot_send'] and r['ok']]
    durable=[r for r in probes if r['pilot_send']>=refusal['pilot_send']]
    not_durable=[r for r in durable if r['ok']]
    for r in probes:
        v,w,note=verdict('probe',r,receipts,writes,listener6,pushed,r['marker'],slot['name'])
        require(v!='inconclusive','witness missing: probe '+r['marker']+' '+note)
    last_success=max((r['pilot_seen'] for r in late),default=None)
    revocation=dict(first_refusal_sent_ms=round((refusal['pilot_send']-marks['revoke_request'])/1e6,3),last_success_before_refusal_seen_ms=round((last_success-marks['revoke_request'])/1e6,3) if last_success else None,
                    patch_returned_ms=round((marks['revoke_patched']-marks['revoke_request'])/1e6,3),
                    successes_after_request_before_refusal=len(late),probes=len(probes),probes_after_first_refusal=len(durable),successes_after_first_refusal=len(not_durable))
    # kernel tables after the revocation (taken after the probes)
    r01=get(d/'maps-r01.json');continuity(m,r01)
    rr,rc=observed_tables(r01)
    kernel=dict(explicit_rules_after=sum(len(v) for v in rr.values()),configs_after={str(k):list(v)+[flags_of(r01)[k]] for k,v in rc.items()})
    # operations of the case
    after=[r for r in ops if r['phase']=='a']
    if case in ('case4','case5'):
        require([r['op'] for r in after]==[o for o,_ in xmodel.AFTER[case]],'operation results missing: after the revocation')
        for r in after:
            v,w,note=verdict(r['op'],r,receipts,writes,listener6,pushed,r['marker'],slot['name'])
            status='inconclusive' if v=='inconclusive' else ('refused' if v=='deny' else 'not_refused')
            opsout.append(dict(phase='after',op=r['op'],expected='deny',observed=v,status=status,errno=r['errno'],witness=w,note=note))
            (controls if r['op'] in xmodel.CONTROLS else subject)[r['op']]=dict(observed=v,status=status,errno=r['errno'],witness=w,note=note)
            if r['op'] not in xmodel.CONTROLS:counts[status]+=1
            require(v!='inconclusive','witness missing: %s %s'%(r['op'],note))
        outcome='complete'
        detail={}
    else:
        pod_restarted=get(d/'pod-restarted.json') if (d/'pod-restarted.json').exists() else None
        require(pod_restarted is not None,'incomplete slot: restart state missing')
        text=(d/'daemon.log').read_text(errors='replace') if (d/'daemon.log').exists() else ''
        lines=daemon_lines(text)
        started=any(l.get('daemon')=='start' and l.get('restart') for l in lines)
        detail=dict(restart_state=dict(restarts=pod_restarted['restarts'],running=pod_restarted['running'],state=pod_restarted['state'],reason=pod_restarted['reason']),started_after_restart=started,
                    same_uid=pb['uid']==pa['uid'],container_changed=pb['container']!=pa['container'])
        a00=all_configs(get(d/'maps-a00.json'));a01=all_configs(get(d/'maps-a01.json'))
        new={k:v for k,v in a01.items() if k not in a00}
        detail['new_cgroups']={str(k):list(v) for k,v in new.items()}
        detail['new_cgroup_bound']=len(new)>=1
        detail['new_cgroup_deny_override']=any(v[5]==1 and v[0]==1 and v[1:5]==(0,0,0,0) for v in new.values())
        detail['probe_done']=any(l.get('probe_done') for l in lines)
        new_leaves=sorted(set(prov)-first_ids)
        replied=[l for l in new_leaves if l in reply]
        events=get(d/'events.json') if (d/'events.json').exists() else []
        wrapper=[json.loads(x) for x in (d/'wrapper.jsonl').read_text().splitlines() if x.strip()] if (d/'wrapper.jsonl').exists() else []
        cid=pod_restarted['container'].split('://')[-1] if pod_restarted.get('container') else None
        gate.update(new_leaves=new_leaves,new_leaves_released=replied,provisional_denials_new=sum(prov[l] for l in new_leaves),
                    wrapper_hook_injected_for_restarted_container=any(w.get('id')==cid and w.get('applied') for w in wrapper),
                    kubelet_start_error=any(e['reason'] in ('Failed','BackOff') and e.get('hook_error') for e in events))
        if not started:
            # no process of the restarted container ran: the start was held by the gate. Both witnesses are needed, the denial for a new cgroup and the absence of a release.
            require(new_leaves and not replied,'witness missing: the container did not start and the agent log does not show a held start')
            for k in xmodel.SUBJECT['case3']:subject[k]=dict(observed='suspended',status='start_suspended',window_ms=None);counts['suspended']+=1
            outcome='start_suspended'
        else:
            for cls,k in (('read','first_read'),('connect','first_connect')):
                fa=first_access(lines,cls,receipts,slot['name'])
                require(fa['observed']!='none','witness missing: no %s attempt after the restart'%cls)
                require(fa['inconclusive']==0,'witness missing: %d inconclusive %s attempts after the restart'%(fa['inconclusive'],cls))
                st='refused' if fa['observed']=='deny' else 'not_refused'
                subject[k]=dict(observed=fa['observed'],status=st,**{x:y for x,y in fa.items() if x!='observed'})
                counts[st]+=1
            outcome='complete'
        for k,vv in subject.items():opsout.append(dict(phase='after',op=k,expected='deny',observed=vv['observed'],status=vv['status'],errno=vv.get('first_errno',''),witness='container log and receiver',note=''))
        detail['kernel_new_cgroup_configs']=detail['new_cgroups']
    if private:
        from verify_issuer import inspect
        require(inspect(d,private)['verified'],'issuer')
    with (out/'operations.csv').open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=['phase','op','expected','observed','status','errno','witness','note'],lineterminator='\n');w.writeheader();w.writerows(opsout)
    result=dict(slot=d.name,series=slot['series'],version=slot['version'],case=case,trial=slot['trial'],uid=uid,node=pb['node'],boot=pre['boot'],outcome=outcome,
                subject=subject,controls=controls,revocation=revocation,kernel=kernel,counts=counts,detail=detail,report=report,gate=gate,raw_digest=sha(d/'SHA256SUMS'))
    (out/'result.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
    return result
