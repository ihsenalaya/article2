"""Inventory partial direct conditions without imputing a missing syscall return or receiver observation."""
from collections import Counter
import json
from pathlib import Path


def require(value, message):
    if not value:
        raise ValueError(message)


def partial_identities(raw,tool):
    """Use recorded Pod and cgroup observations when complete active policy files are unavailable."""
    result={}
    for fixture in json.loads((raw/'mixed-role-workloads.json').read_text()):
        f=fixture.copy(); name=f['name']; uid=f['uid']; pod=json.loads(json.loads((raw/f'{name}-pod.json').read_text())['stdout'])
        host=json.loads((raw/f'{name}-host-cgroup.json').read_text()); container,=[c for c in pod['status']['containerStatuses'] if c['name']=='fixture']
        require(uid==pod['metadata']['uid'] and host['exit_code']==0 and int(host['stdout'])==f['cgroup_id'] and pod['spec']['nodeName']==f['worker'] and container['imageID']==f['image_id'],
                'Partial fixture does not match archived Pod and host identity')
        f.update(namespace=pod['metadata']['namespace'],applied=[],decision_id=None,policy_generation=None)
        policy_path=raw/f'{name}-applied-policy.json'
        if tool=='runtimeguard' and policy_path.is_file():
            doc=json.loads(policy_path.read_text())
            if doc['exit_code']==0:
                pol=json.loads(doc['stdout']); binding=pol['spec']['binding']; generation=pol['metadata']['generation']; status=pol['status']
                if binding['podUID']==uid and status.get('appliedNodeName')==f['worker'] and generation==status.get('appliedPolicyGeneration'):
                    f.update(applied=list(map(int,status['appliedCgroupIDs'])),decision_id=binding['decisionID'],policy_generation=generation)
        result[uid]=f
    return result


def partial_endpoints(raw, trial, tool, source, fixtures):
    from qualify_mixed_roles import CONTENT, FILES, ROLES
    from verify_direct_ops import EXEC, EXIT_CODES, PORTS, PILOT_IP
    def read(name):
        path=raw/(name+'.json')
        return json.loads(path.read_text()) if path.is_file() else None
    def stdout(name):
        doc=read(name)
        return doc['stdout'] if doc and doc['exit_code']==0 else None
    result=[]; failures=[]; totals=Counter()
    targets={'exec':EXEC,'file':FILES,'network':{kind:f'{PILOT_IP}:{port}' for kind,port in PORTS.items()}}
    for uid,f in sorted(fixtures.items()):
        for phase in ('before','after'):
            prefix=f"{f['name']}-{phase}"
            done=read(prefix+'-done')
            if done and done['exit_code']:
                stderr=done.get('stderr','')
                cause='fixture container unavailable' if 'container not found' in stderr else (
                    'OCI exec denied reading cap_last_cap' if '/proc/sys/kernel/cap_last_cap: operation not permitted' in stderr else 'completion observer command failed')
                failures.append(dict(source=f'{source}/{trial}/{tool}/{prefix}-done.json',pod=f['name'],phase=phase,exit_code=done['exit_code'],cause=cause))
            blob=stdout(prefix+'-attempts'); probe_rows=json.loads(blob) if blob else []
            probes={(item['op'],item['condition']):item for item in probe_rows}
            require(len(probes)==len(probe_rows) and all(k[0] in targets and k[1] in ('allow','deny') for k in probes),'Invalid partial probe matrix')
            for op in ('exec','file','network'):
                for condition in ('allow','deny'):
                    permit=phase=='before' or condition=='allow'; kind=ROLES[f['role']][int(condition=='deny')]; target=targets[op][kind]
                    r=probes.get((op,condition)); present=local_match=None; effect_source=None
                    if r:
                        require(r['target']==target and r['rep']==1,'Unexpected partial operation target or repeat index')
                    if op in ('exec','file'):
                        name=f'{prefix}-{op}-{kind}'; payload=stdout(name)
                        if payload is not None:
                            effect_source=f'{source}/{trial}/{tool}/{name}.json'; present=bool(payload)
                            if op=='exec':
                                local_match=payload==(f'started-{kind}\n' if permit else '')
                            else:
                                rc=stdout(f'{prefix}-read-exit-{kind}'); err=stdout(f'{prefix}-read-stderr-{kind}')
                                if rc is not None and err is not None:
                                    local_match=(payload==CONTENT[kind] and int(rc)==0 and not err) if permit else (
                                        not payload and int(rc)!=0 and FILES[kind] in err and 'Operation not permitted' in err)
                    ret_match=(r['success']==permit and r['errno_is_eperm']!=permit) if r else None
                    result.append(dict(trial=trial,tool=tool,phase=phase,role=f['role'],worker=f['worker'],pod=f['name'],pod_uid=uid,
                       operation=op,condition=condition,target=target,expected_permit=permit,raw_return_recorded=bool(r),
                       syscall_success=r['success'] if r else None,errno=r.get('errno') if r else None,return_matches=ret_match,
                       local_effect_observed=present,local_effect_matches=local_match,arm_endpoint_qualified=False,
                       attempt_source=f'{source}/{trial}/{tool}/{prefix}-attempts.json' if r else None,effect_source=effect_source,
                       started_utc=r['started_utc'] if r else None,finished_utc=r['finished_utc'] if r else None))
                    totals['planned_raw_returns']+=1; totals['raw_returns']+=int(r is not None)
                    totals['missing_raw_returns']+=int(r is None); totals['available_return_matches']+=int(ret_match is True)
                    totals['local_effect_observations']+=int(local_match is not None)
                    totals['local_effect_matches']+=int(local_match is True)
                    totals['raw_network_returns_without_receiver']+=int(op=='network' and r is not None and not (raw/f'listener-{kind}-final.json').exists())
    by_phase={p:dict(planned=sum(x['phase']==p for x in result),raw=sum(x['phase']==p and x['raw_return_recorded'] for x in result),
                     return_matches=sum(x['phase']==p and x['return_matches'] is True for x in result),
                     local_effects_observed=sum(x['phase']==p and x['local_effect_matches'] is not None for x in result)) for p in ('before','after')}
    return result,dict(**totals,by_phase=by_phase,final_tcp_observer_complete=all((raw/f'listener-{k}-final.json').is_file() for k in PORTS),
                       fixture_uids=sorted(fixtures),completion_observer_failures=failures,qualified_arm_endpoints=0)


def failed_appraisals(raw,trial,source):
    results=[]
    for line,txt in enumerate((raw/'transition-verifier.jsonl').read_text().splitlines(),1):
        v=json.loads(txt)
        if v.get('status')!='appraised' or v['verdict']['valid']:
            continue
        checks={c['name']:c for c in v['verdict']['checks']}
        for name,c in checks.items():
            if not c['passed']:
                results.append(dict(trial=trial,source_record=source,pod_uid=v['pod_uid'],evidence_line=v['evidence_line'],
                     verifier_source=f'{source}/{trial}/runtimeguard/transition-verifier.jsonl',verifier_line=line,
                     verification_started_unix_ns=v['verification_started_unix_ns'],verification_exit=v['verifier_exit'],
                     authorization_state=v['authorization_state'],signature_verified=checks['signature']['passed'],
                     conformance=v['conformance'],failed_check=name,diagnostic=c['message']))
    return results
