"""F4 acquisition joins from independent Kubernetes, worker and clock recordings."""
import base64
import csv
import hashlib
import json
from pathlib import Path
from f4_qualification import load, qualify, require, IMAGE, AGENT
from f4_metrics import validate
from f4_plan import roster
import f4_clockcheck
import legacy_verify
from replay import get, digest
NODE='runtimeguard-worker-a'


def encode(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()+b'\n'


def rows(path):
    return [load(line) for line in path.read_bytes().splitlines()]


def policy_entry(policy, uid, name, ns):
    spec, st = policy['spec'], policy['status']
    meta = policy['metadata']
    ref=dict(name=name,namespace=ns)
    require(spec['targetRef']==spec['placementDecisionRef']==ref and meta['name']==name and
            meta['namespace']==ns and spec['binding']['podUID']==uid and
            spec['binding']['nodeIdentity']==NODE and spec['enforcementMode']=='audit'
            and st['decision']=='active' and st['enforcementReadyAt'], 'policy binding')
    require(all(spec[k]=={'defaultAction':'deny'} for k in ('exec','fileAccess','networkEgress','deviceAccess')),
            'policy actions')
    return dict(uid=meta['uid'],generation=meta['generation'],target_uid=uid,mode=spec['enforcementMode'],
                decision=st['decision'],enforcement_ready_at=st['enforcementReadyAt'])


def normalize(folder, setup, aslot):
    slot=get(folder/'slot.json')
    a=slot['attempt']
    row,=[r for r in roster() if r['slot']==slot['slot']]
    require(slot==aslot and all(row[k]==slot[k] for k in row),'planned configuration')
    name,=slot['names']
    ns=slot['namespace']
    require(slot['names'][name]==NODE and slot['image']==IMAGE and ns=='run-'+name[:-4], 'name and node')
    journal=rows(folder/'pilot.jsonl')
    def many(kind):
        return [r for r in journal if r['kind']==kind]
    def only(kind):
        r,=many(kind)
        return r
    pilot, created, closed=map(only,('pilot','created','closed'))
    require(journal[0]==pilot and journal[-1]==closed and not many('pilot_error') and not many('api_error')
            and pilot['attempt']==a and created['name']==name and closed['rows']==1, 'pilot stream')
    uid=created['uid']
    agent=setup['agent']
    tracked=row['observation']=='ON'
    cmd=get(folder/'command.json')
    before=get(folder/'api-before.json')
    result=get(folder/'invoked.json')
    barrier=get(folder/'barrier.json')
    collected=get(folder/'collected.json')
    release=get(folder/'cleanup.json')
    checkmap=get(folder/release['binding_probe'])
    boot=result['boot_id']
    require(before['previous_absent'] and before['system_pods']==len(before['occupancy']) and before['other_pods']==0
            and before['node']==NODE and before['max_pods']==110 and before['capacity']==dict(cpu='8',pods='110')
            and setup['session']==cmd['session']==before['session'] and setup['node']['boot']==boot and
            all(r['boot_id']==boot for r in [before,barrier['worker'],collected['stamp'],release['requested'],
                                             release['checked'],checkmap]), 'exclusive profile and boot')
    require(result['ok'] and checkmap['ok'] and cmd['attempt']==result['attempt']==a
            and cmd['uid']==uid==result['uid']==barrier['ready']['uid'] and cmd['agent_uid']==agent['uid']
            and cmd['observation']==row['observation'] and cmd['user_mask']==row['user_mask']
            and cmd['argv']==row['argv'].split() and result['invocation']['argv']==cmd['argv']
            and cmd['namespace']==ns and result['cid']==cmd['cid']==barrier['ready']['cid']
            and checkmap['cgroup']==result['cgroup'] and checkmap['config_map_id']==result['config_map_id']
            and collected['agent']==agent and agent['image']==AGENT, 'worker and workload identity')
    inv=result['invocation']
    clock=f4_clockcheck.assess(folder,boot,pilot['boot'],inv['read_ns'],created['mono_ns'])
    project=clock.pop('project')
    bounds=clock.pop('bounds')
    require(clock['during']>0, 'no complete receive/send pair inside the worker invocation')
    first, last, end = many('boundary')
    require([b['phase'] for b in (first,last,end)]==['before','after','end'], 'boundary order')
    initial=first['container']
    for b in (first,last,end):
        r=b['container']
        require(b['name']==name and b['uid']==uid and r['name']=='workload' and r['ready'] and r['restartCount']==0
                and r['containerID']=='containerd://'+cmd['cid'] and r['imageID']==slot['image'], 'pod continuity')
    require(many('pod') and all(e['obj']['metadata']['uid']==uid and e['event']!='DELETED' and
            not e['obj']['metadata'].get('deletionTimestamp') for e in many('pod')), 'pod history')
    require(len(many('initial'))==len(many('batch'))==int(tracked) and not many('decision_failed'), 'decision count')
    if tracked:
        decision=first['decision']
        require(decision and decision['decision']=='allow' and decision['name']==name and
                all(x['decision']['uid']==decision['uid'] and x['decision']['decision']=='allow'
                    for x in (last,end)), 'decision continuity')
        pol=policy_entry(first['policy'],uid,name,ns)
        require(all(policy_entry(x['policy'],uid,name,ns)==pol for x in (last,end)), 'changed policy')
        require(many('policy') and all(y['event']!='DELETED' and
                y['obj']['metadata']['uid']==pol['uid'] for y in many('policy')), 'policy identity')
        for event in many('policy'):
            if first['mono_ns']<=event['mono_ns']<=end['mono_ns']:
                require(policy_entry(event['obj'],uid,name,ns)==pol,'intervening policy change')
        decision_uid=decision['uid']
    else:
        require(all(x['decision'] is None and x['policy'] is None for x in (first,last,end))
                and not many('policy') and not many('report') and not many('report_snapshot'),'untracked controls')
        decision_uid=pol=None
    verification=legacy_verify.verify(folder,boot_id=boot,project=bounds)
    reports=[]
    for rev in verification['audit']:
        require(tracked and rev['uid']==uid==rev['reported_uid'] and rev['mode']=='simulated', 'report scope')
        obj,=[r['obj'] for r in many('report') if r['obj']['metadata']['resourceVersion']==rev['rv']]
        require(obj['status']['policyGeneration']==pol['generation'], 'policy generation')
        reports.append(dict(uid=uid,policy_uid=pol['uid'],generation=pol['generation'],
                            **{k:rev[k] for k in ('sha256','node','mode','valid','authorized_and_compliant')}))
    profile=result['profiles']
    require([p['phase'] for p in profile]==['before','during','after'] and
            all(p['hooks']==setup['tracepoints'] for p in profile), 'hooks changed')
    for s in profile:
        s.update(clock_offset_ns=clock['offset_ns'],policy=pol,decision_uid=decision_uid)
        if tracked:
            require(s['entry'] is not None and s['entry']['mode']=='audit', 'lost cgroup')
        else: require(s['entry'] is None,'unexpected cgroup binding')
    ready=barrier['worker']['mono_ns']
    require(any(p['mono_ns']==barrier['ready']['ready_ns'] and p['uid']==uid and p['ready'] and p['policy_ok']
                for p in many('poll')), 'readiness barrier')
    require(project(first['mono_ns'])[1]<=ready and project(last['mono_ns'])[0]>=inv['read_ns'][1]
            and project(closed['mono_ns'])[1]<=collected['stamp']['mono_ns'], 'cross-host order')
    cleanup=dict(uid=uid,cgroup=result['cgroup'],requested_ns=release['requested']['mono_ns'],
                 checked_ns=release['checked']['mono_ns'],binding_absent=checkmap['binding_absent'])
    require(release['namespace']==ns and cleanup['requested_ns']<=checkmap['read_ns'][0]
            <=checkmap['read_ns'][1]<=cleanup['checked_ns'], 'cleanup scope')
    for endpoint, key in [('pods','pod_absent'),('runtimesecuritypolicies','policy_absent'),
                          ('aiplacementdecisions','decision_absent'),('runtimeplacementevidences','evidence_absent')]:
        rec=release['resources'][endpoint]
        cleanup[key]=bool(rec['rv']) and rec['matches']==[]
    obs=dict(slot=row['slot'],attempt=a,uid=uid,node=NODE,vm_size='Standard_D8s_v7',
             clock='CLOCK_MONOTONIC',boot_id=boot,agent_uid=agent['uid'],cid=cmd['cid'],cgroup=result['cgroup'],
             restarts=initial['restartCount'],agent_restarts=agent['restarts'],exclusive=True,
             previous_absent=before['previous_absent'],stream_complete=True,
             image=initial['imageID'],agent_image=agent['image'],binary_sha256=result['binary_sha256'],
             ready_ns=ready,invocations=[inv],profiles=profile,tracking_continuous=True,
             collected_ns=collected['stamp']['mono_ns'],watch_complete=True,revisions=len(reports),
             reports=reports,report_coverage=('observed' if reports else 'observed_absence') if tracked else 'not_applicable',
             cleanup=cleanup)
    times=[dict(line=i,kind=e['kind'],pilot_ns=e['mono_ns'],worker_ns=project(e['mono_ns']))
           for i,e in enumerate(journal,1) if 'mono_ns' in e]
    extra=dict(clocks=clock,events=times,audit=verification['audit'],counts=verification['counts'],
               cleanup_entry_absent=checkmap['entry_absent'])
    files={'stdout.json':base64.b64decode(result['stdout_b64'],validate=True),
           'stderr.txt':base64.b64decode(result['stderr_b64'],validate=True),
           'observations.json':encode(obs)}
    receipt=dict(slot=row['slot'],schema='f4-v1',uid=uid,attempt=a,kind=slot['kind'],retry_of=slot['retry_of'],
                 sha256={k:digest(v) for k,v in files.items()})
    return files,receipt,extra


def put(folder,files,receipt):
    folder.mkdir(exist_ok=False,parents=True)
    for k,data in files.items():
        (folder/k).write_bytes(data)
    (folder/'receipt.json').write_bytes(encode(receipt))
    return qualify(folder,next(r for r in roster() if r['slot']==receipt['slot']))
