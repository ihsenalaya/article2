"""Validate each sealed attempt while the next deployment is collecting."""
import argparse, csv, json, os, time, tempfile
from pathlib import Path
import audit_activity, replay_decisions, replay, time_audit, verify_offline, roster
from replay import check, get

def inspect(directory,private=None):
    trial=replay.recompute(directory)
    slot=get(directory/'slot.json')
    report=verify_offline.verify(directory,lambda row:None)['counts']
    counts={k:report.get(k,0) for k in ('compared','rejected','disagreements','signature_failures',
        'missing_policy','missing_receipt','orphan_receipt','hash_pair_other_generation','cleanup_verified')}
    result=dict(session=directory.parent.name,attempt=directory.name,slot=slot['slot'],
        pilot=slot['pilot'],status=trial['status'],archive_sha256=get(directory/'manifest.json')['sha256'],
        report_checks=counts,finished=trial.get('finished',True))
    if private is not None:
        result['issuer_checks']=replay_decisions.inspect(directory,private/directory.parent.name)
    if trial['status']!='ok':
        result['reason']=trial['reason']
        return result
    for key in ('disagreements','signature_missing','scope_mismatch','missing_policy','orphan_receipt','missing_receipt'):
        check(not report.get(key),key)
    check(counts['compared']>0,'missing verification')
    if trial['pilot']:return result
    plan=next(r for r in roster.roster() if r['slot']==trial['slot'])
    check(plan.items()<=slot.items(),'configuration mismatch')
    m=trial['metrics']
    required=('active_pods','signed_pods','valid_pods','ready_pods','stable_pods','verified_reports',
        'report_revisions','unbound_reports','updates_expected','updates_attempted','updates_applied',
        'updates_missed','updates_not_published','offered_ops','attempted_ops','achieved_ops','missed_ops',
        'failed_ops','agent_cycles','generated','emitted','dropped','agent_cpu_cores','node_cpu_cores',
        'node_mem_mib','agent_mem_mib','cycle_ms_mean','api_calls_per_cycle','achieved_ops_s',
        'initial_activation_receipt_ms_n','initial_publication_receipt_ms_n','max_boundary_lag_ms')
    result['values']={k:m[k] for k in required}
    check(m['updates_expected']==m['updates_attempted'] and not m['policy_mismatch_rows']
          and not m['missing_verdicts'] and not m['unbracketed_window_events'],'journal coverage')
    check(m['workers_with_cycle_brackets']==m['workers'],'cycle brackets')
    summary=[]
    writers={k:lambda row:None for k in audit_activity.FIELDS}
    writers['by_trial']=summary.append
    audit_activity.analyze_trial(directory,trial,{k:str(v) for k,v in plan.items()},writers)
    check(len(summary)==1,'activity table')
    result['uid_checks']=summary[0]
    anchors=[]
    def record(name,**row):
        if name=='overlap':result['common_window']=row
        if name=='anchors':anchors.append(row)
    with tempfile.TemporaryDirectory() as work:
        replay.export(directory,Path(work))
        time_audit.audit(Path(work),slot,record)
    check(all(any(r['phase']=='load' and r['node']==n for r in anchors) for n in set(slot['names'].values())),
          'missing in-window check')
    result['clock_checks']=dict(anchors=len(anchors),max_width_ns=max(r['width_ns'] for r in anchors),
        observed=sum(r['observed'] for r in anchors),requested=sum(r['requested'] for r in anchors))
    return result

def run(root,dest,private,follow):
    dest.mkdir(exist_ok=True,parents=True)
    while True:
        for release in sorted((root/'sessions').glob('*/*/release.json')):
            d=release.parent
            path=dest/(d.name+'.json')
            if path.exists():continue
            check(get(release)['verified_absent'],'teardown')
            receipt=inspect(d,private)
            blob=json.dumps(receipt,sort_keys=True,allow_nan=False,indent=2).encode()+b'\n'
            check(not any(b in blob for b in (b'PRIVATE KEY',b'PRIVATE_KEY_HEX',b'privateKeyHex',
                b'Bearer ',b'client-key-data',b'AGENT_SIGNING_KEY_HEX',b'placement-token')),'unsafe output')
            tmp=(private or dest)/(path.name+'.partial')
            tmp.write_bytes(blob)
            tmp.replace(path)
            print(d.name,receipt['status'],flush=True)
        if not follow or (private/'end-replay').exists():break
        time.sleep(20)

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('root',type=Path)
    p.add_argument('dest',type=Path)
    p.add_argument('--private',type=Path)
    p.add_argument('--follow',action='store_true')
    a=p.parse_args()
    check(not a.follow or a.private is not None,'use private path for follow mode')
    run(a.root,a.dest,a.private,a.follow)
