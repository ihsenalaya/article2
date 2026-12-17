"""Offline gate. Uses only public observations and pinned protocol code."""
import os,sys,hashlib,datetime,statistics,csv,bisect
from test_binding import old,read,rows,valid,Path,json,re,b
from kernel import match,stamp
from collections import Counter
here=Path(__file__).resolve().parent
campaign=here.parents[2]
sys.path[:0]=[str(campaign/'scripts'),str(campaign/'qcpu/timing')]
from bounds import causal_window
from replay_private_clocks import summarize
def digest(value,canonical=True):
    return hashlib.sha256(json.dumps(value,sort_keys=canonical,separators=(',',':')).encode()).hexdigest()
def decision(d,spec):
    b=spec['binding']
    issued=int(b['decisionNonce'])//10**9
    payload=dict(decision_id=b['decisionID'],decision_version=b['decisionVersion'],
        decision_epoch=b['decisionEpoch'],decision_nonce=b['decisionNonce'],
        pod_uid=b['podUID'],pod_spec_hash=b['podSpecHash'],image_digest=b['imageDigest'],
        model_digest=b['modelDigest'],node_identity=b['nodeIdentity'],runtime_class=b['runtimeClass'],
        evidence_hash='test-evidence-hash',policy_hash='test-policy-hash',issued_at=issued,expires_at=issued+360,
        exec_policy_request=dict(enforcement_mode='enforce',default_action='allow'),
        file_policy_request=dict(default_action='allow',allowed_file_paths=['/dev/null']),
        network_policy_request=dict(default_action='deny',allowed_cidrs=spec['networkEgress']['allowedCIDRs'],allowed_ports=[32182,443,6443]))
    issuer=read(d,'issuer')
    assert issuer['verified'] and issuer['uid']==b['podUID']
    assert read(d,'D-final')['token_sha256']==issuer['token_sha256']==read(d,'D-before')['token_sha256']
    if digest(payload,False)!=issuer['payload_sha256']:
        payload['issued_at']+=1
        payload['expires_at']+=1
    assert digest(payload,False)==issuer['payload_sha256'],'issuer request'
    assert digest(payload)==spec['derivation']['decisionHash'],'D hash'
def table(f,items):
    with f.open('w',newline='') as stream:
        w=csv.DictWriter(stream,fieldnames=items[0],lineterminator='\n')
        w.writeheader();w.writerows(items)
def verify(d,output):
    from facts import preserve
    facts,joined,errors=preserve(d,output)
    assert facts['markers'] is not None and not errors and len(joined)==1000,'incomplete raw linkage'
    output.mkdir(exist_ok=True,parents=True)
    identity=read(d,'identity')
    e=identity['expected'];first=identity['first'];before=identity['before'];after=identity['after']
    uid=e['uid'];leaf=first['leaf'];slot=read(d,'slot')
    assert slot['trial']==e['trial'] and slot['name']==e['target']['name']
    assert read(d,'initial')['uid']==uid
    assert read(d,'agent-before')==read(d,'agent-after') and not read(d,'agent-before')['restarts']
    p=read(d,'P-active');m=read(d,'maps-active')
    # S8: the signed report is an optional attestation. Without it the live kernel maps and the policy still bind the start.
    t=read(d,'T-active') if (d/'T-active.json').exists() else None
    b.continuity(first,after,e,before['container'])
    b.continuity(before,after,e,before['container'])
    assert before['mono']<=m['start']<=m['end']<=after['mono']
    b.policy(p,e,leaf)
    b.maps(m,p,leaf,e['boot'])
    decision(d,p['spec'])
    key=(d/'public.hex').read_text().strip()
    assert key==read(here,'keys')[slot['version']]
    if t is not None:
        external=rows(d,'verdicts')[-1]
        assert external['rv']==t['metadata']['resourceVersion'] and external['rc']==0 and external['euid']!=0
        b.proof(t,p,e,valid(t,key) and external['verdict']['valid'],identity['floor'],first['utc'],after['utc'])
        assert t['status']['agentIntegrity']['imageDigest']==read(d,'agent-before')['image']
        assert not any(t['status'].get(k,0) for k in ('dropCount','eventsDroppedSinceLastEvidence'))
    logs=(d/'agent.log').read_text().splitlines()
    def event(tag,after=0):
        # A plan applied before the provisional confirmation was revoked by that confirmation (guard.go, RevokeCgroup):
        # under concurrency the agent may apply a plan to a leaf before its hook arrives, so activation is the first
        # plan that starts after the provisional confirmation.
        line=next((l for l in logs if 'startup '+tag in l and uid in l and f' leaf={leaf} ' in l and (tag!='plan' or 'ok=true trusted=true enforce=true skipped=0' in l)
                  and (tag!='plan' or int(re.search(r' from_ns=(\d+)',l)[1])>after)),None)
        if line is None:raise ValueError('agent log lacks the startup '+tag+' record of the leaf')
        return {k:int(v) for k,v in re.findall(r'(\w+)=(\d+)',line)}
    plan=event('plan',event('provisional')['confirmed_ns'] if slot['version']=='revision' else 0)
    assert plan['generation']==e['generation']
    a0,a1=plan['from_ns'],plan['to_ns']
    from s8cfg import ACTIVATION_LIMIT_NS
    assert 0<=a1-a0<=ACTIVATION_LIMIT_NS[int(slot.get('concurrency',1))],'activation width'
    trace=read(d,'trace-end');tick=trace['trace']
    assert trace['boot']==read(d,'trace-begin')['boot']==e['boot']==read(d,'setup')['worker_boot']
    assert trace['stats'] and all(not re.search(r'(?:overrun|dropped events): [1-9]',s) for s in trace['stats'])
    status=read(d,'status')
    def find(kind,sub):
        l,=[l for l in tick if kind in l and sub in l]
        return l
    def cg(l):return int(re.search(r' id=(\d+)',l)[1])
    cid=status['containerStatuses'][0]['containerID'].split('//')[1]
    assert cid==first['container'] and status['phase']=='Succeeded'
    paths=[l for l in tick if 'cgroup_mkdir:' in l and uid.replace('-','_') in l and 'cri-containerd-' in l]
    created=find('cgroup_mkdir:',cid)
    assert cg(created)==leaf and created in paths
    exe=find('sched_process_exec:','filename=/probe ')
    assert ' pid='+str(first['pid'])+' ' in exe
    stages=dict(created=stamp(created),activate_lo=a0,activate_hi=a1,exec=stamp(exe),maps_begin=m['start'],maps_end=m['end'])
    launcher=None
    if slot['condition']=='S2':
        init=status['initContainerStatuses'][0]['containerID'].split('//')[1]
        launcher=cg(find('cgroup_mkdir:',init))
        l=find('sched_process_exec:','filename=/runtime-guard-launcher ')
        launchpid=re.search(r' pid=(\d+)',l)[1]
        stages['launcher_exec']=stamp(l)
        stages['launcher_exit']=stamp(find('sched_process_exit:',' pid='+launchpid+' '))
        assert launcher!=leaf and stages['launcher_exit']<stages['created']
    sandbox,=[cg(l) for l in paths if cg(l) not in (launcher,leaf)]
    revision_order=None
    if slot['version']=='revision':
        stages['provisional']=event('provisional')['confirmed_ns']
        stages['authorized']=event('reply')['activation_ns']
        stages['reply']=event('reply')['reply_ns']
        revision_order=stages['created']<=stages['provisional']<=a0<=a1<=stages['authorized']<=stages['reply']<stages['exec']
    assert stages['exec']<=first['mono']<=stages['maps_begin']
    app=rows(d,'probe')
    markers=rows(d,'receiver')
    rx={r['marker']:r for r in markers if '/' in r['marker']}
    assert len(rx)+4==len(markers) and len(app)==1000
    assert {r['id'] for r in app}=={f"{slot['trial']}/{i:04d}/{port}" for i in range(500) for port in (32181,32182)}
    assert set(rx)=={r['id'] for r in app if r['connect_errno']==0}
    calls=match(tick,app,rx,logs,identity,rows(d,'candidates'),(a0,a1))
    stages['first_connect']=calls[0]['kernel_ns']
    anchors=rows(d,'anchors')
    clock=summarize(dict(reference='pilot',observations=[dict(node='worker',samples=anchors,workload_created_before_probes=True,workload_created_after_probes=True)]))['nodes']['worker']
    obs=sorted((r[k]['monotonic_ns'],causal_window(r)) for r in anchors if r['status']=='observed' for k in ('t2','t3'))
    ts=[a for a,_ in obs]
    def bound(ns):
        i=bisect.bisect_left(ts,ns-1000)-1;j=bisect.bisect_right(ts,ns+1000)
        assert i>=0 and j<len(ts)
        lo,hi=obs[i][1][0],obs[j][1][1]
        return dict(pilot_low=lo,pilot_high=hi,width_ns=hi-lo)
    stages_table=[dict(stage=k,worker_ns=v,**bound(v)) for k,v in sorted(stages.items(),key=lambda z:z[1])]
    for r in calls:r.update(bound(r['kernel_ns']))
    table(output/'calls.csv',calls);table(output/'timeline.csv',stages_table)
    (output/'clock.json').write_text(json.dumps(clock,indent=2,sort_keys=True)+'\n')
    assert all(0<=r['width_ns']<=50000000 for r in calls+stages_table),'TQ1'
    assert all(abs(r['user_ns']-r['kernel_ns'])<=2000000 for r in calls),'local budget'
    forbidden=[r for r in calls if r['port']==32181]
    control=[r for r in calls if r['port']==32182 and r['phase']=='post']
    from policy_s import disposition
    decision_stats=disposition(calls)
    denial=decision_stats['first_denial_ns']
    summary=dict(slot=d.name,version=slot.get('reference',slot['version']),condition=slot['condition'],trial=e['trial'],uid=uid,node=e['node'],boot=e['boot'],container=cid,
        unit=slot.get('unit'),stratum=slot.get('stratum'),delay_ms=slot.get('delay_ms',0),concurrency=slot.get('concurrency',1),member=slot.get('member',1),
        pid=first['pid'],sandbox=sandbox,launcher=launcher,leaf=leaf,generation=e['generation'],decision=e['decision'],policy=e['policy'],report=t['metadata']['resourceVersion'] if t else None,attested=t is not None,
        representative=t['status']['cgroupID'] if t else None,calls=len(calls),verifier=True,pre_receipts=sum(r['result']=='pre_effect' for r in forbidden),
        post_receipts=sum(r['result']=='post_effect' for r in forbidden),boundary=sum(r['phase']=='boundary' for r in forbidden),
        denied=sum(r['result']=='kernel_denial' for r in forbidden),allowed=sum(r['port']==32182 and r['result']=='received' for r in calls),
        unobserved=sum(r['verdict']=='missing' for r in calls),max_width_ns=max(r['width_ns'] for r in calls),exec_minus_activation_ns=stages['exec']-a1,
        first_protection_ns=stages.get('provisional',a1)-stages['created'],first_denial_ns=None if denial is None else denial-min(r['kernel_ns'] for r in forbidden),
        before=sum(len(read(d,'before')['data'][k]) for k in ('exec_rules','file_rules','net_rules')),after=sum(len(read(d,'after')['data'][k]) for k in ('exec_rules','file_rules','net_rules')))
    (output/'summary.json').write_text(json.dumps(summary,indent=2)+'\n')
    from facts import durable
    durable(output/'ordering.json',dict(revision_order=revision_order,observed_effects=summary['pre_receipts']+summary['post_receipts']))
    assert revision_order is not False,'early revision execution or invalid stage order'
    return summary
if __name__=='__main__':
    for s in sys.argv[1:]:
        d=here/'calibration'/s
        summary=verify(d,here/'analysis'/s)
        print(s,summary['pre_receipts'],summary['after'])
