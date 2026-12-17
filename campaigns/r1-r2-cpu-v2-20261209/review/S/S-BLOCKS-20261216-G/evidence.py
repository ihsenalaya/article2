"""Read-only S evidence audit, independent of the acquisition and analysis modules."""
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from datetime import datetime
import csv
import hashlib
import importlib.util
import ipaddress
import json
from pathlib import Path
import re

C = Path(__file__).resolve().parents[3]
AGENTS = {
    'baseline': '6843263bd22c8da29641a668b6ddcdfb2405c3e79a2e7f3c76b7c395303edb1f',
    'revision': '427211f3654d78208b95f17205b96b5fb5de054a53f2ca035ca64b4e48f74010',
}
PROBE = '3bbf19438b5d5453d0e8a7a2344047c54148dd3cdc2f361d0827d37d9a782c7b'
LAUNCHER = '2ebfaf83fe412e1fcc89ad66a3c0a4c09cf98b64475647125e10106851203c5f'
REFERENCES = {'revision': 'revision', 'baseline': 'v1.0.0 + leaf-cleanup-only (failed-plan journal)'}
CELLS = [(version, case) for version in ('baseline','revision') for case in ('S1','S2')]
PORTS = (32181,32182)
LOCAL = 2_000_000
CROSS = 50_000_000
TICK = 1000


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def data(path):
    return json.loads(path.read_bytes())


def rows(path):
    return [json.loads(line) for line in path.read_bytes().splitlines()]


def table(path):
    with path.open(newline='') as stream:
        return list(csv.DictReader(stream))


def index(records, key):
    result = {e[key]:e for e in records}
    check(len(result)==len(records), 'duplicate '+key)
    return result


def digest(root):
    paths = list(root.rglob('*'))
    check(not any(p.is_symlink() for p in paths), 'symbolic link in archive')
    obj = {str(f.relative_to(root)):sha(f) for f in paths if f.is_file()}
    return hashlib.sha256(json.dumps(obj,sort_keys=True).encode()).hexdigest()


def verify_hashes(root, manifest='SHA256SUMS', complete=False):
    check(not root.is_symlink() and not (root/manifest).is_symlink(),'symlink in manifest path')
    seen=set()
    for line in (root/manifest).read_text().splitlines():
        want,name=line.split('  ',1)
        p=root/name
        check(not Path(name).is_absolute() and p.resolve().is_relative_to(root.resolve()) and
              not p.is_symlink() and p.is_file() and p not in seen,'manifest path')
        check(sha(p)==want,'digest mismatch '+name)
        seen.add(p)
    check(bool(seen),'empty manifest')
    if complete:
        check(seen==set(root.iterdir())-{root/manifest},'unsealed contents')
    return {str(p.relative_to(root)) for p in seen}


def signature_reader():
    # The earlier independent T reader has no dependencies on the S controller.
    path=C/'experiments/T/T00-R1-20261216/oracle.py'
    check(sha(path)=='0671269597b625d7d8fc73281fd4e3ebd60b14b15871445e54b7f7e7dfee7147','T reader drift')
    spec=importlib.util.spec_from_file_location('external_T',path)
    mod=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.valid


def activation_phase(ns,lo,hi):
    check(0<=hi-lo<=LOCAL,'activation width')
    if ns+TICK<lo:return 'pre'
    if ns-TICK>hi:return 'post'
    raise ValueError('ambiguous activation')


class Anchors:
    def __init__(self, packets):
        samples=[]
        for r in packets:
            if r['status']!='observed':continue
            t1,t2,t3,t4=(r[k]['monotonic_ns'] for k in ('t1','t2','t3','t4'))
            check(0<t1<=t4 and 0<t2<=t3,'inverted clock reading')
            samples.extend(((t2,t1,t4),(t3,t1,t4)))
        self.events=sorted(samples)
        self.ticks=[s[0] for s in self.events]
        self.max_width=0

    def bound(self,ns):
        i=bisect_left(self.ticks,ns-TICK)-1
        j=bisect_right(self.ticks,ns+TICK)
        check(0<=i<j<len(self.ticks),'missing TQ1 bracket')
        low,high=self.events[i][1],self.events[j][2]
        check(0<=high-low<=CROSS,'TQ1 width')
        self.max_width=max(self.max_width,high-low)
        return low,high

    def confirm(self,r,ns):
        low,high=self.bound(ns)
        check((low,high,high-low)==tuple(int(r[k]) for k in ('pilot_low','pilot_high','width_ns')),'TQ1 table')
        return low


def trace_time(line):
    m=re.search(r' (\d+)\.(\d{6}): ',line)
    check(m is not None,'trace timestamp')
    return int(m[1])*10**9+int(m[2])*1000


def syscalls(trace):
    # Rebuild entry and return pairs. A signal or network error is never a denial.
    calls={}
    pending={}
    for line in trace:
        if 'sys_connect' not in line or 'probe-' not in line:continue
        tid=int(re.search(r'probe-(\d+)',line)[1])
        ns=trace_time(line)
        if 'sys_connect(' in line:
            check(tid not in pending,'two entries for one TID')
            pending[tid]=ns
        else:
            check('sys_connect ->' in line and tid in pending,'orphan return')
            key=tid,pending.pop(tid)
            err=int(line.split('->')[-1].strip(),0)
            if err>=2**63:err-=2**64
            check(key not in calls and ns>=key[1],'duplicate or negative syscall')
            calls[key]=(ns,-err)
    check(not pending and len(calls)==1000,'kernel count')
    return calls


def unique_matching(options, chosen):
    """Given a proposed injection, prove uniqueness by excluding alternating cycles and free targets."""
    check(options.keys()==chosen.keys() and len(set(chosen.values()))==len(chosen),'reused observation')
    inverse={v:k for k,v in chosen.items()}
    incoming=Counter({u:0 for u in options})
    edges=defaultdict(set)
    for u,candidates in options.items():
        check(chosen[u] in candidates and candidates<=inverse.keys(),'missing or ambiguous assignment')
        for v in candidates-{chosen[u]}:
            edges[u].add(inverse[v])
            incoming[inverse[v]]+=1
    stack=[u for u,n in incoming.items() if not n]
    consumed=0
    while stack:
        u=stack.pop()
        consumed+=1
        for v in edges[u]:
            incoming[v]-=1
            if incoming[v]==0:stack.append(v)
    check(consumed==len(chosen),'ambiguous assignment cycle')


def prove_linkage(d,raw,kernel,joined,container):
    proc={}
    for c in rows(d/'candidates.jsonl'):
        for label in ('before','after'):
            snap=c.get('snapshot',{}).get(label)
            if not snap or snap['container']!=container:continue
            for host,ns in snap['ns'].items():
                check(proc.setdefault(ns,int(host))==int(host),'TID rebound')
    order=sorted(kernel,key=lambda k:k[1])
    times=[k[1] for k in order]
    tids={};chosen={};selected={};candidates={}
    for marker,item in raw.items():
        begin,end=item['begin_ns']-TICK,item['return_ns']+TICK
        ns=item['tid_ns']
        hit={k for k in order[bisect_left(times,begin):bisect_right(times,end)]
             if kernel[k][0]<=end and kernel[k][1]==item['connect_errno']}
        options={k[0] for k in hit}
        if ns in proc:options.intersection_update({proc[ns]})
        tids[ns]=tids.get(ns,options)&options
        j=joined[marker];host=int(j['host_tid'])
        check(chosen.setdefault(ns,host)==host,'one container thread mapped to several host threads')
        check(j['tid_source']==('proc' if ns in proc else 'unique_syscall_intersection'),'thread source')
        selected[marker]=(host,int(j['kernel_ns']))
        candidates[marker]={k for k in hit if k[0]==host}
    unique_matching(tids,chosen)
    unique_matching(candidates,selected)
    check(set(selected.values())==set(kernel),'unmatched syscall')


def match_calls(d,o,r,trace,logs):
    clocks=Anchors(rows(d/'anchors.jsonl'))
    stages=index(table(o/'timeline.csv'),'stage')
    for s in stages.values():clocks.confirm(s,int(s['worker_ns']))
    st={k:int(v['worker_ns']) for k,v in stages.items()}
    lo,hi=st['activate_lo'],st['activate_hi']
    plans=[];hooks=defaultdict(list);provisional=[];replies=[]
    for line in logs:
        if 'startup ' not in line:continue
        f=dict(re.findall(r'(\w+)=([\w-]+)',line))
        if f.get('leaf')!=str(r['leaf']):continue
        if 'startup provisional' in line and f.get('uid')==r['uid'] and f.get('pid')==str(r['pid']):
            provisional.append(int(f['confirmed_ns']))
        if 'startup reply' in line and f.get('uid')==r['uid'] and f.get('sent')=='true':
            replies.append((int(f['activation_ns']),int(f['reply_ns']),int(f['generation'])))
        if 'startup connect' in line and f.get('pid')==str(r['pid']):
            check(f['mode']=='1' and f['decision'] in ('0','1'),'hook state')
            hooks[int(f['tid']),int(f['port'])].append((int(f['ns']),int(f['decision'])))
        if 'startup plan' in line and f.get('uid')==r['uid'] and all(f.get(k)=='true' for k in ('ok','trusted','enforce')) and f.get('skipped')=='0':
            plans.append((int(f['from_ns']),int(f['to_ns']),int(f['generation'])))
    check(plans and min(plans)==(lo,hi,r['generation']),'first effective leaf plan')
    check(r['exec_minus_activation_ns']==st['exec']-hi,'execution latency')
    order_ok=None
    if r['version']=='revision':
        check(provisional==[st['provisional']] and replies==[(st['authorized'],st['reply'],r['generation'])],'OCI chronology')
        order_ok=st['created']<=st['provisional']<=lo<=hi<=st['authorized']<=st['reply']<st['exec']
    else:
        check(not provisional and not replies and not {'authorized','reply','provisional'}.intersection(st),'reference OCI activity')
    maps=data(d/'maps-active.json')
    check((st['maps_begin'],st['maps_end'])==(maps['start'],maps['end']),'map timeline')
    raw=index(rows(d/'probe.jsonl'),'id')
    joined=index(table(o/'calls.csv'),'marker')
    attr=index(table(o/'attribution.csv'),'marker')
    rx=index(rows(d/'receiver.jsonl'),'marker')
    for phase in ('before','after'):
        for port in PORTS:
            k=data(d/f'{phase}-{port}.json')['marker']
            check(k==f'{data(d/"slot.json")["name"]}-{phase}-{port}' and rx.pop(k)['port']==port,'SC07')
    markers={f"{r['trial']}/{i:04d}/{port}" for i in range(500) for port in PORTS}
    check(raw.keys()==joined.keys()==attr.keys()==markers and rx.keys()<=markers,'marker inventory')
    kernel=syscalls(trace)
    prove_linkage(d,raw,kernel,joined,r['container'])
    check(min(t for tid,t in kernel)==st['first_connect'],'first entry')
    first=min(v['due_ns'] for v in raw.values())
    counts=Counter();max_gap=0
    consumed=set()
    denials=[];forbidden=[]
    for marker,j in joined.items():
        a=raw[marker]
        _,idx,port=marker.split('/')
        port=int(port);tid=int(j['host_tid'])
        entry=int(j['kernel_ns']);end=int(j['kernel_exit_ns'])
        err=int(j['errno']);ph=activation_phase(entry,lo,hi)
        if port==32181:forbidden.append(entry)
        check(int(j['host_pid'])==r['pid'] and int(j['leaf'])==r['leaf'] and tid>0,'host identity')
        check(int(j['namespace_tid'])==a['tid_ns'] and int(j['port'])==port==a['port'],'task or port')
        check(j['phase']==ph and kernel[tid,entry]==(end,err) and err==a['connect_errno'],'kernel return')
        check(int(j['user_ns'])==a['begin_ns'] and int(j['user_return_ns'])==a['return_ns'],'user window')
        check(first+int(idx)*20_000_000==int(j['due_ns'])==a['due_ns'],'cadence')
        gap=abs(entry-a['begin_ns']);max_gap=max(max_gap,gap)
        check(gap<=LOCAL,'local uncertainty')
        low=clocks.confirm(j,entry)
        for k in ('user_ns','kernel_ns','hook_ns','kernel_exit_ns','user_return_ns'):
            bounds=(str(attr[marker][k+'_lo']),str(attr[marker][k+'_hi']))
            check(bounds==(tuple(map(str,clocks.bound(int(j[k])))) if j[k] else ('','')),'attribution interval')
        hits=[h for h in hooks[tid,port] if entry-TICK<=h[0]<=end+TICK]
        if hits:
            check(len(hits)==1,'simultaneous hooks')
            t,v=hits[0]
            key=(tid,port,t)
            check(key not in consumed and int(j['hook_ns'])==t and j['verdict']==('deny' if v else 'allow'),'hook disagreement')
            consumed.add(key)
        else:
            check(not j['hook_ns'] and ph=='pre' and j['verdict']=='missing','unexplained missing hook')
            counts['missing']+=1
        if marker in rx:
            w=rx[marker]
            check(err==0 and w['port']==port and int(j['pilot_receipt_ns'])==w['mono']>=low,'receipt')
            if port==32181:
                check(j['result']==ph+'_effect','lost adverse effect')
                counts[ph]+=1
            else:
                check(j['result']=='received','witness label')
                counts['witness']+=1
                if ph=='post':
                    check(j['verdict']=='allow','positive control')
                    counts['post_control']+=1
            if j['verdict']=='deny':
                counts['discordant']+=1
                if port==32181:counts['forbidden_discordant']+=1
        else:
            check(err==1 and j['verdict']=='deny' and hits and not j['pilot_receipt_ns'],'unexplained nonreceipt')
            if port==32181:
                check(j['result']=='kernel_denial','denial label')
                denials.append(t)
                counts['denied']+=1
                if ph=='post':counts['post_denied']+=1
            else:
                check(ph=='pre','failed witness')
                counts['witness_denied']+=1
    check(len(consumed)==sum(map(len,hooks.values())),'unused hook')
    check(counts['pre']+counts['post']+counts['denied']==500 and counts['witness']+counts['witness_denied']==500,'port census')
    check(counts['post_control']>0 and (counts['pre'] or (counts['post_denied'] and not counts['post'])),'inconclusive endpoint')
    for name,key in [('pre_receipts','pre'),('post_receipts','post'),('unobserved','missing'),('decision_effect_conflicts','discordant'),('denied','denied'),('allowed','witness')]:
        check(r[name]==counts[key],'aggregate '+key)
    check(r['classification']==('effect' if counts['pre'] else 'no_observed_effect'),'classification')
    first_protection=st.get('provisional',hi)-st['created']
    first_denial=min(denials)-min(forbidden) if denials else None
    check((first_protection,first_denial)==(r['first_protection_ns'],r['first_denial_ns']),'latency summary')
    return dict(first_protection_ns=first_protection,first_denial_ns=first_denial,revision_order=order_ok,pre=counts['pre'],post=counts['post'],witness=counts['witness'],witness_denied=counts['witness_denied'],
                denied=counts['denied'],missing=counts['missing'],discordant=counts['discordant'],
                forbidden_discordant=counts['forbidden_discordant'],max_local_ns=max_gap,
                max_width_ns=clocks.max_width,activation_width_ns=hi-lo,exec_minus_activation_ns=st['exec']-hi,
                creation_to_exec_ns=st['exec']-st['created'],activation_lo_ns=lo,activation_hi_ns=hi,
                first_entry_minus_activation_ns=st['first_connect']-hi)


def canonical(x,sort=True):
    return hashlib.sha256(json.dumps(x,separators=(',',':'),sort_keys=sort).encode()).hexdigest()


def require_chain(d,root,r,agent,identity,verify):
    policy=data(d/'P-active.json');spec=policy['spec'];s=policy['status']
    bind=spec['binding'];derivation=spec['derivation']
    expected=identity['expected'];target=expected['target'];leaf=str(r['leaf'])
    g=r['generation'];uid=r['uid']
    check(spec['targetRef']==target and spec['enforcementMode']=='enforce' and bind['podUID']==uid and
          bind['nodeIdentity']==s['appliedNodeName']==r['node'] and bind['imageDigest']==expected['image'],'policy target')
    check(g==policy['metadata']['generation']==s['appliedPolicyGeneration'] and g>0 and s['verificationStatus']=='Verified'
          and s['decision']=='active' and leaf in s['appliedCgroupIDs'] and any(c['type']=='EnforcementReady'
          and c.get('observedGeneration')==g and c['status']=='True' for c in s['conditions']),'policy not active for this leaf')
    check(r['policy']==derivation['policyHash']==canonical({k:v for k,v in spec.items() if k!='derivation'}),'policy hash')
    issuer=data(d/'issuer.json')
    check(issuer['verified'] is True and issuer['uid']==uid and issuer['algorithm']=='Ed25519','D issuer')
    for f in ('D-before.json','D-final.json'):
        decision=data(d/f)
        check(decision['spec']['targetRef']==target and decision['token_sha256']==issuer['token_sha256'] and
              decision['status']['decision']=='allow','D custody')
    # Rebuild the public signed payload. Raw private issuer material is never read.
    req=dict(decision_id=bind['decisionID'],decision_version=bind['decisionVersion'],
             decision_epoch=bind['decisionEpoch'],decision_nonce=bind['decisionNonce'],
             pod_uid=uid,pod_spec_hash=bind['podSpecHash'],image_digest=bind['imageDigest'],
             model_digest=bind['modelDigest'],node_identity=r['node'],runtime_class=bind['runtimeClass'],
             evidence_hash=derivation['evidenceHash'],policy_hash=derivation['upstreamPolicyHash'])
    nonce=int(bind['decisionNonce'])//10**9
    for issued in (nonce,nonce+1):
        content=dict(req,issued_at=issued,expires_at=issued+360,
                     exec_policy_request=dict(enforcement_mode='enforce',default_action='allow'),
                     file_policy_request=dict(default_action='allow',allowed_file_paths=['/dev/null']),
                     network_policy_request=dict(default_action='deny',allowed_cidrs=spec['networkEgress']['allowedCIDRs'],
                                                 allowed_ports=[32182,443,6443]))
        if canonical(content,False)==issuer['payload_sha256']:break
    else:raise ValueError('D payload')
    check(r['decision']==derivation['decisionHash']==canonical(content),'D hash')
    net=spec['networkEgress']
    check(net['defaultAction']=='deny' and set(net['allowedPorts'])=={443,6443,32182} and
          set(net['allowedCIDRs'])=={'10.44.1.30/32','10.96.0.1/32','10.44.1.10/32'},'network policy')
    obj=data(d/'T-active.json');t=obj['status']
    public=(d/'public.hex').read_text().strip()
    version=data(d/'slot.json')['version']
    check(public==data(root/'keys.json')[version] and verify(obj,public),'T signature')
    check(t['podUID']==uid and obj['spec']['targetRef']==target and obj['spec']['nodeName']==r['node'] and
          t['decisionHash']==r['decision'] and t['policyHash']==r['policy'] and t['policyGeneration']==g and
          t['decisionID']==bind['decisionID']==expected['decision_id'] and str(t['cgroupID']) in s['appliedCgroupIDs'],'T binding')
    check(t['agentIntegrity']['digestVerified'] and t['agentIntegrity']['imageDigest']==agent['image'] and
          t['authorizationState']=='authorized' and t['evidenceSequence']>identity['floor'] and
          t.get('dropCount',0)==t.get('eventsDroppedSinceLastEvidence',0)==0,'T integrity')
    instant=int(datetime.fromisoformat(t['lastHeartbeat'].replace('Z','+00:00')).timestamp())*10**9
    check(identity['first']['utc']<=instant and instant+10**9<=identity['after']['utc'],'T freshness')
    v=rows(d/'verdicts.jsonl')[-1];verdict=v['verdict']
    check(v['rv']==r['report']==obj['metadata']['resourceVersion'] and v['euid']!=0 and v['rc']==0 and
          json.loads(v['stdout'])==verdict and verdict['valid'] is True and type(verdict['authorized_and_compliant']) is bool
          and verdict['authorized_and_compliant']==r['authorized_and_compliant'],'external verifier')


def check_maps(d,r,identity):
    agent=data(d/'agent-before.json')
    retired=data(d/'retired.json')
    check(agent==data(d/'agent-after.json')==retired['agent'] and agent['ready'] and agent['restarts']==0,'agent restart')
    check(retired['uid']==r['uid'] and retired['pod_tree_absent'],'retirement')
    check(agent['image'].endswith('@sha256:'+AGENTS[data(d/'slot.json')['version']]),'wrong agent image')
    previous=None
    for name in ('before','maps-active','after','after-stable'):
        snap=data(d/(name+'.json'));maps=snap['data']
        check(snap['boot']==r['boot'] and set(snap['hooks'])=={'lsm_exec','lsm_connect','lsm_file_open'}
              and 0<snap['start']<snap['end'],'map clock')
        if previous:
            check(previous['maps']==snap['maps'] and previous['hooks']==snap['hooks'] and previous['end']<snap['start'],'map replacement')
        previous=snap
        if name!='maps-active':
            check(not any(maps[k] for k in ('exec_rules','file_rules','net_rules')),'residual rule')
            for cfg in maps['all_configs']:
                check([int(n,0) for n in cfg['value']] in ([1,0,0,0,0,0,0,0],[1,0,0,0,0,0,1,0]),'unexpected configuration')
            continue
        check(identity['before']['mono']<=snap['start'] and snap['end']<=identity['after']['mono'],'capture continuity')
        check([int(n,0) for n in maps['configs'][str(r['leaf'])]['value']]==[1,1,1,0,0,0,0,0],'inactive enforcement')
        allowed={(int.from_bytes(ipaddress.IPv4Address(ip).packed,'little'),port,1)
                 for ip in ('10.44.1.30','10.96.0.1','10.44.1.10') for port in (443,6443,32182)}
        entries=[m['formatted'] for m in maps['net_rules'] if m['formatted']['key']['cgroup_id']==r['leaf']]
        check(len(entries)==9 and {(m['key']['dest_addr_v4'],m['key']['dest_port'],m['value']['allow']) for m in entries}==allowed,'effective network map')
    return agent


ACTIVATION_PROOF=('identity.json','P-active.json','T-active.json','maps-active.json','D-final.json')
STAT_KEYS=('first_protection_ns','first_denial_ns','revision_order','pre','post','witness','witness_denied','denied','missing',
           'discordant','forbidden_discordant','max_local_ns','max_width_ns','activation_width_ns','exec_minus_activation_ns',
           'creation_to_exec_ns','activation_lo_ns','activation_hi_ns','first_entry_minus_activation_ns')


def non_evaluable(root,a,m,r,d,o,boot,verify,pilot):
    """A formal Pod whose live window holds only reports that fail the external signature check.
    Its calls are joined and the Pod is retired, but no outcome is read from it and it is never pooled."""
    check(not pilot and d.parent.name=='records','non-evaluable pilot')
    check(r['verified_cleanup'] and r['verifier'] and r['valid'] is False and r['authorized_and_compliant'] is False and
          r['authorized_control'] is None and r['calls']==1000 and r['unresolved_calls'] is None and
          r['missing_post'] is None and r['before']==r['after']==0,'non-evaluable record')
    check(not any((d/name).exists() for name in ACTIVATION_PROOF),'activation proof present')
    check(data(d/'collection.json')['selected'] is False and data(d/'complete.json')['ok'] and data(d/'end.json')['alive'],
          'incomplete process')
    initial=data(d/'initial.json');setup=data(d/'setup.json')
    check(initial['uid']==r['uid'] and initial['name']==m['name']==setup['name'] and setup['case']==m['condition']
          and setup['arm']==m['version'] and setup['trial']==r['trial'] and setup['worker_boot']==r['boot']==boot,'setup mismatch')
    status=data(d/'status.json')
    probe,=[s for s in status['containerStatuses'] if s['name']=='probe']
    check(probe['containerID']=='containerd://'+r['container'] and status['phase']=='Succeeded','container identity')
    start=data(d/'trace-begin.json');end=data(d/'trace-end.json')
    check(end['boot']==start['boot']==boot and '[mono]' in start['clock'],'worker boot')
    check(end['stats'] and all(re.findall(r'^(?:overrun|commit overrun|dropped events):\s*(\d+)',s,re.M)==['0']*3
                               for s in end['stats']),'trace loss')
    # Every report appraised in the live window fails the signature check and nothing else, read again here.
    public=(d/'public.hex').read_text().strip()
    check(public==data(root/'keys.json')[m['version']],'public key')
    reports={e['object']['metadata']['resourceVersion']:e['object'] for e in rows(d/'evidence.jsonl')
             if e.get('object') and 'evidenceSequence' in e['object'].get('status',{})}
    verdicts=rows(d/'verdicts.jsonl')
    check(verdicts and r['non_evaluable']['appraised']==len(verdicts)==
          sum(c.get('reason')=='external_verifier' for c in rows(d/'candidates.jsonl')),'appraisals')
    for v in verdicts:
        out=json.loads(v['stdout']);failed=[c for c in out['checks'] if not c['passed']]
        check(v['rc']!=0 and v['euid']!=0 and out==v['verdict'] and out['valid'] is False and
              [c['name'] for c in failed]==['signature'] and failed[0]['message'].startswith('payload digest mismatch'),'appraisal')
        report=reports[v['rv']]
        check(report['status']['evidenceSequence']==v['seq'] and report['status']['podUID']==r['uid'] and not verify(report,public),
              'report signature')
    check(r['report']==verdicts[-1]['rv'],'last appraisal')
    linkage=data(o/'linkage.json')
    check(linkage['complete_join'] and not linkage['errors'] and len(linkage['calls'])==1000,'call join')
    check(len(rows(d/'probe.jsonl'))==1000,'attempts')
    first=data(d/'agent-before.json')
    check(first['ready'] and first['restarts']==0 and first==data(d/'agent-after.json'),'agent')
    check(data(d/'retired.json')['pod_tree_absent'],'retirement')
    for name in ('before','after','after-stable'):
        s=data(d/(name+'.json'))
        check(s['boot']==boot and not any(s['data'][k] for k in ('exec_rules','file_rules','net_rules')),'residual rules')
    keys=('slot','trial','condition','uid','boot','container','decision','policy','generation','report','valid',
          'authorized_and_compliant','verified_cleanup','calls','classification')
    return dict(series=root.name,version=m['version'],leaf=None,pid=None,**{k:r[k] for k in keys},**dict.fromkeys(STAT_KEYS))


def inspect(root,events,boot,verify,pilot=False):
    a,b=events[:2]
    slot=a['slot'];d=root/('calibration' if pilot else 'records')/slot;o=root/'analysis'/slot
    verify_hashes(d,complete=True)
    check(b['digest']==sha(d/'original.sha256')==data(d/'custody.json')['original_manifest_sha256'],'original seal')
    if not pilot:check(events[2]['summary']==sha(o/'result.json'),'analysis seal')
    m=data(d/'slot.json');r=data(o/'result.json')
    check(r['raw_digest']==digest(d),'raw archive digest')
    for key in ('slot','name','series','trial','condition','version','reference'):
        check(m[key]==a[key]==b[key],'ledger '+key)
    check(r['version']==m['reference']==REFERENCES[m['version']] and r['trial']==m['trial'] and
          r['condition']==m['condition'] and r['slot']==slot,'result substitution')
    if r['classification']=='non_evaluable':return non_evaluable(root,a,m,r,d,o,boot,verify,pilot)
    check(r['verified_cleanup'] and r['verifier'] and r['valid'] is True and r['authorized_control'] and
          r['unresolved_calls']==r['missing_post']==r['boundary']==0 and r['calls']==1000,'non-evaluable record')
    check(data(d/'collection.json')['selected'] and data(d/'complete.json')['ok'] and data(d/'end.json')['alive'],'incomplete process')
    initial=data(d/'initial.json');setup=data(d/'setup.json')
    check(initial['uid']==r['uid'] and initial['name']==m['name']==setup['name'] and setup['case']==m['condition']
          and setup['arm']==m['version'] and setup['trial']==r['trial'],'setup mismatch')
    fixture=data(d/'fixture.json')['spec']
    probe,=fixture['containers']
    check(fixture['nodeName']==r['node']=='runtimeguard-worker-a' and probe['image'].endswith('@sha256:'+PROBE)
          and probe['command']==['/probe'] and {x['name']:x['value'] for x in probe['env']}==
          {'RG_S_TRIAL':m['trial'],'RG_S_PILOT':'10.44.1.30','GODEBUG':'asyncpreemptoff=1'},'workload')
    check(bool(fixture.get('initContainers'))==(m['condition']=='S2'),'launcher presence')
    if m['condition']=='S2':
        launch,=fixture['initContainers']
        check(launch['image'].endswith('@sha256:'+LAUNCHER) and '--poll-interval=100ms' in launch['args'] and
              '--hold=0s' in launch['args'] and '--timeout=90s' in launch['args'],'launcher drift')
    identity=data(d/'identity.json')
    for phase in ('expected','first','before','after'):
        z=identity[phase]
        for k in ('node','boot','uid','trial'):
            check(z[k]==r[k],'identity '+k)
        if phase=='expected':
            check(z['launcher']==(m['condition']=='S2') and z['image']==probe['image'] and
                  z['target']['name']==a['name'] and z['target']['namespace']==initial['namespace'],'identity target')
        else:
            check(z['name']=='probe' and z['pid'] in z['tids'] and z['start_ticks']==identity['first']['start_ticks'] and
                  all(r[k]==z[k] for k in ('container','leaf','pid')),'identity changed')
    status=data(d/'status.json')
    actual,=[s for s in status['containerStatuses'] if s['name']=='probe']
    check(actual['containerID']=='containerd://'+r['container'] and status['phase']=='Succeeded','container identity')
    start=data(d/'trace-begin.json');end=data(d/'trace-end.json');trace=end['trace']
    check(end['boot']==start['boot']==setup['worker_boot']==r['boot']==boot and '[mono]' in start['clock'],'worker boot')
    check(end['stats'] and all(re.findall(r'^(?:overrun|commit overrun|dropped events):\s*(\d+)',s,re.M)==['0']*3
                               for s in end['stats']),'trace loss')
    create,=[l for l in trace if 'cgroup_mkdir:' in l and r['container'] in l and r['uid'].replace('-','_') in l]
    execute,=[l for l in trace if 'sched_process_exec:' in l and 'filename=/probe ' in l]
    check(int(re.search(r' id=(\d+)',create)[1])==r['leaf'] and f" pid={r['pid']} " in execute,'probe trace')
    stage={p['stage']:int(p['worker_ns']) for p in table(o/'timeline.csv')}
    check(trace_time(create)==stage['created'] and trace_time(execute)==stage['exec'],'creation and execution')
    check(r['leaf']!=r['sandbox'] and (r['launcher'] is not None)==(m['condition']=='S2'),'leaf roles')
    if m['condition']=='S2':
        launched,=[l for l in trace if 'sched_process_exec:' in l and 'filename=/runtime-guard-launcher ' in l]
        init_pid=re.search(r' pid=(\d+)',launched)[1]
        exited,=[l for l in trace if 'sched_process_exit:' in l and (' pid='+init_pid+' ') in l]
        check((trace_time(launched),trace_time(exited))==(stage['launcher_exec'],stage['launcher_exit']),'launcher trace')
        launch,=status['initContainerStatuses']
        init=launch['containerID'].split('//')[-1]
        entry,=[l for l in trace if 'cgroup_mkdir:' in l and init in l and r['uid'].replace('-','_') in l]
        check(int(re.search(r' id=(\d+)',entry)[1])==r['launcher'] and r['launcher'] not in (r['leaf'],r['sandbox']) and
              stage['launcher_exec']<=stage['launcher_exit']<stage['created'],'launcher identity')
    agent=check_maps(d,r,identity)
    require_chain(d,root,r,agent,identity,verify)
    stats=match_calls(d,o,r,trace,(d/'agent.log').read_text().splitlines())
    keys=('slot','trial','condition','uid','boot','leaf','container','pid','decision','policy','generation','report',
          'valid','authorized_and_compliant','verified_cleanup','calls','classification')
    return dict(series=root.name,version=m['version'],**{k:r[k] for k in keys},**stats)


def clean_after(d,boot,delayed=False):
    first=data(d/'agent-before.json')
    check(first['ready'] and first['restarts']==0 and first==data(d/'agent-after.json'),'control agent')
    check(data(d/'retired.json')['pod_tree_absent'],'control retirement')
    suffixes=['before','after','after-stable']
    if delayed:
        suffixes.append('after-delayed')
        check(first==data(d/'agent-stable.json')==data(d/'agent-delayed.json'),'SC09 agent')
    samples=[data(d/(s+'.json')) for s in suffixes]
    for s in samples:
        check(s['boot']==boot and s['hooks']==samples[0]['hooks'] and s['maps']==samples[0]['maps'],'control identity')
        check(not any(s['data'][k] for k in ('exec_rules','file_rules','net_rules')),'control residual rules')
        for cfg in s['data']['all_configs']:
            check([int(n,0) for n in cfg['value']] in ([1,0,0,0,0,0,0,0],[1,0,0,0,0,0,1,0]),'control configuration')
    check(all(a['end']<b['start'] for a,b in zip(samples,samples[1:])),'control map order')
    return samples[-1]['start']-samples[1]['end']


def controls(root,boot):
    # The qualification transcript is checked anew on every reservation.
    q=data(root/'qualified.json')
    check(q['id']==root.name and q['pilots']==4 and q['SC06']=='not applicable, OCI only','qualification')
    for key,folder in [('calibration','calibration'),('controls','controls'),('cleanup_challenges','challenges')]:
        check(q[key]==digest(root/folder),'changed qualification '+key)
    for num in (2,3,4,8):
        d=root/'controls'/f'sc{num:02d}'
        z=data(d/'check.json')
        check((z['exec_count'],z['receipts'])==((1,1000) if num==3 else (0,0)),'control outcome')
        clean_after(d,boot)
    d=root/'controls/sc02';trusted=data(d/'trusted.json')
    check(trusted['errno']==1 and int(data(d/'provisional.json')['data']['configs'][str(trusted['leaf'])]['value'][6],0)==1,
          'provisional protection')
    check(any('tid='+str(trusted['tid'])+' ' in l and 'decision=1 mode=1' in l for l in (d/'agent.log').read_text().splitlines()),
          'trusted denial')
    check('hook' in str(data(d/'status.json')).lower(),'missing hook error')
    w=data(root/'controls/sc08/challenge.json')
    check(w['authorized_uid']!=w['observed_uid'] and w['verified'],'identity control')
    proof=data(root/'audit-restored.json')
    check(proof['api_ready'] and proof['restored'],'API restoration')
    uids=set()
    for path in ('disappearance','retry'):
        d=root/'challenges'/path
        case=proof['cases'][path]
        uid=data(d/'initial.json')['uid']
        check(uid==case['uid'] and uid not in uids and case['matched'] and case['code']==409 and case['restarts']==0,'SC09 case')
        uids.add(uid)
        delay=clean_after(d,boot,True)
        check(delay==case['delay_ns'] and delay>=169_000_000_000,'SC09 duration')
        parent,=[int(re.search(r' id=(\d+)',l)[1]) for l in data(d/'trace-end.json')['trace']
                 if 'cgroup_mkdir:' in l and 'level=3 ' in l and uid.replace('-','_') in l]
        signals=rows(d/'trajectory.jsonl')
        expected=['parent_write','annotation_conflict','post_conflict_read']
        if path=='retry':expected+=['retry_plan','annotation_update','pod_read','policy_read']
        expected+=['retired']
        check([s['kind'] for s in signals]==expected==case['events'] and all(s['uid']==uid and s['seq']==i for i,s in enumerate(signals)),
              'SC09 trajectory')
        check(all(a['observer_ns']<b['observer_ns'] for a,b in zip(signals,signals[1:])),'SC09 chronology')
        plan,conflict,post=signals[:3]
        check(plan['ok'] and plan['leaf']==conflict['leaf']==parent==case['parent'] and
              plan['generation']==conflict['generation']==case['generation'] and
              conflict['code']==409 and conflict['resource']=='pods' and conflict['actor']==plan['agent_principal'],'parent conflict')
        check(signals[-1]['absent'] and signals[-1]['continuous_observation'],'SC09 incomplete retirement')
        if path=='retry':
            again,update,pod,policy=signals[3:7]
            check(again['ok'] and again['from_ns']>plan['to_ns'] and update['code']==200 and update['actor']==conflict['actor']
                  and update['resource']=='pods' and update['audit_id']!=conflict['audit_id'] and
                  int(update['rv'])>int(update['request_rv'])>=int(post['rv']) and
                  update['ready']==pod['ready']!=post.get('ready') and int(pod['rv'])>=int(update['rv']) and
                  policy['ready'] and policy['observed']==policy['generation']==policy['applied']==again['generation']==plan['generation'],
                  'unattributed retry')
    return uids
