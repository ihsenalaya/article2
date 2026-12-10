#!/usr/bin/env python3
"""Resume the recorded second direct session after the pair-2 RuntimeGuard collection window."""
import argparse
from collections import Counter
from datetime import datetime, timezone
import fcntl
import gzip
from hashlib import sha256
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile

from independent_direct_check import count_arm, load, read_command, require, rows

COMMIT='441749166c66b3af3880413366ada4c5420244ca'


def now():
    return datetime.now(timezone.utc).isoformat()


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def write(path, value):
    data=(json.dumps(value,indent=2,allow_nan=False)+'\n').encode()
    with tempfile.NamedTemporaryFile(dir=path.parent,delete=False) as tmp:
        tmp.write(data); tmp.flush(); os.fsync(tmp.fileno())
    os.replace(tmp.name,path)


def preserve(path, data):
    if path.exists():
        require(path.read_bytes()==data, f'Conflicting preserved bytes for {path.name}')
    else:
        with path.open('xb') as f:
            f.write(data); f.flush(); os.fsync(f.fileno())


def validate(args):
    import analyze_direct_repetitions as replay
    import direct_series as frozen
    from appraise_evidence import evidence_policy_key,policy_key
    from follow_evidence import OBJECT_EVENTS
    from replay_tetragon_fixture_attribution import epoch_ns
    from run_protected_resource_windows import TETRAGON
    from verify_file_policy import TOOLS
    q=args.session/'qualification'; raw=q/'trial-02/runtimeguard'; verifier=TOOLS/'r1r2-verify-evidence'
    release=replay.read_release(q,verifier)
    expected={**frozen.freeze_inputs(COMMIT),'scheduled_pairs':list(range(2,11)),
              'order':[list(frozen.condition_order(p)) for p in range(2,11)]}
    require(release==expected,'Recovered session differs from the original pair assignment or freeze')
    chart=gzip.decompress(TETRAGON.read_bytes())
    require(sha256(chart).hexdigest()==frozen.input_manifest()['tetragon_rendered_manifest_sha256'],'Unexpected rendered chart')
    require(not (args.session/'session.json').exists(),'Session is already closed')
    require(args.signer.is_file() and not args.signer.stat().st_mode & 0o077,'Private signer permissions differ')
    source=raw/'condition.json'; initial=load(source)
    require(initial.get('pair')==2 and initial.get('tool')=='runtimeguard' and initial.get('status')=='started',
            'Recovery requires the preserved original open pair-2 condition')
    require(not (q/'series-progress.json').exists() and not (q/'trial-02/tetragon').exists() and
            not any((q/f'trial-{p:02d}').exists() for p in range(3,11)), 'A subsequent condition has already been created')
    require(not (q/'direct-session-recovery.json').exists(),'Another recovery has already started')
    previous=args.session.parent/'session-01/qualification/trial-01'
    all_uids=set(); previous_rg=set()
    for tool in replay.TOOLS:
        fs=load(previous/tool/'mixed-role-workloads.json'); frozen.register_fixtures(fs,all_uids)
        if tool=='runtimeguard': previous_rg={f['uid'] for f in fs}
    fixtures,effect,attempts=replay.direct(raw,'trial-02','runtimeguard')
    frozen.register_fixtures(list(fixtures.values()),all_uids)
    summary=load(raw/'mixed-role-summary.json')
    require(summary['formal'] is True and len(attempts)==48 and all(all(v.values()) for v in effect['phase_overlap'].values())
            and all(a['matched'] for a in attempts if a['phase']=='before') and
            all(l['endpoint_verified'] and not l['orphan_markers'] and not l['unattributed_accepts'] for l in effect['listeners'].values()),
            'Incomplete controls, independent TCP observer or phase overlap')
    matched=effect['verified'] and all(a['matched'] for a in attempts)
    require(summary['verified']==matched,'Raw reconstruction and original effect classification disagree')
    independent,ids,info=count_arm(raw,'trial-02','runtimeguard')
    restored=Counter((r['trial'],r['tool'],r['phase'],r['worker'],r['role'],r['operation'],str(r['expected_permit']),r['pod_uid'],r['started_utc'],
                      r['syscall_success'],r['effect_observed'],r['matched']) for r in attempts)
    require(Counter(independent)==restored and ids==set(fixtures), 'Independent reconstruction differs')
    pub=raw/'transition-agent-public-key.hex'
    require(pub.read_bytes()==(frozen.CORRECTED/pub.name).read_bytes(),'Public verification key differs')
    proof,details=replay.evidence(raw,fixtures,'trial-02',verifier,pub)
    vjournal=rows(raw/'transition-verifier.jsonl'); journal=vjournal[-1]
    require(journal['event']=='journal_summary' and journal['complete'] is False and journal['closed_journals']==['evidence','policy'] and
            [journal[k] for k in ('appraised','accepted','missing_policy','rejected','warnings','verifier_errors')]==[20,20,4,0,0,0],
            'Journal differs from the documented stop point')
    require(len(details)==20 and all(r['valid'] and r['binding_matches'] for r in details) and {r['pod_uid'] for r in details}==ids,
            'Replayed signed receipts do not cover the expected fixture bindings')
    evidence=rows(raw/'transition-evidence-watch.jsonl'); policies=rows(raw/'transition-policy-watch.jsonl')
    keys={policy_key(r['object']) for r in policies if r['type'] in OBJECT_EVENTS}
    missing=[r for r in vjournal if r.get('status')=='matching_policy_missing']
    require(len(missing)==4 and {r['pod_uid'] for r in missing}==previous_rg and
            sorted(r['evidence_line'] for r in missing)==proof['signed_receipts_without_verdict'],'Missing-policy identity or line mismatch')
    for r in missing:
        obj=evidence[r['evidence_line']-1]['object']
        require(obj['status']['podUID']==r['pod_uid'] and obj['status']['signature']['payloadDigest']==r['payload_digest']
                and evidence_policy_key(obj) not in keys,'Unappraised evidence does not match the recorded reason')
    elapsed={}
    last=max(epoch_ns(a['finished_utc']) for a in attempts)
    for label,stream in [('evidence',evidence),('policy',policies)]:
        require(stream[-1]['type']=='COLLECTION_STOPPED','Watch has no explicit closing record')
        elapsed[label]=(epoch_ns(stream[-1]['received_utc'])-last)/1e9
        require(elapsed[label]>=65,'The observed post-workload collection window is shorter than 65 seconds')
        read_command(raw/f'transition-watch-{label}-stop.json')
    for name in ['transition-verifier-stop','listener-allow-stop','listener-deny-stop']:
        read_command(raw/f'{name}.json')
    require('ExecMainStatus=2' in read_command(raw/'transition-verifier-final-state.json').splitlines(),'Unexpected verifier exit status')
    checks=dict(attempts=len(attempts),matched=sum(a['matched'] for a in attempts),matched_expected_effects=matched,
        independent=info,phase_overlap_ns=effect['phase_overlap_ns'],last_operation_finished_utc=max(a['finished_utc'] for a in attempts),
        seconds_from_last_attempt_to_watch_stop=elapsed,live_journal_summary=journal,appraised_current_uids=sorted(ids),
        unmatched_prior_pair_uids=sorted(previous_rg),unappraised_evidence_lines=proof['signed_receipts_without_verdict'])
    return chart,all_uids,checks


def run_arm(q,config,snapshot,signer,chart,pair,tool,seen,outcomes):
    import direct_series as frozen
    from bootstrap_pilot import Bootstrap
    trial=q/f'trial-{pair:02d}'; trial.mkdir(exist_ok=True)
    arm=Bootstrap(config,trial/tool)
    row=dict(pair=pair,tool=tool,started_utc=now(),status='started')
    write(arm.out/'condition.json',row)
    print(f'Direct pair {pair}/10: {tool}',flush=True)
    try:
        def verify_fixtures(fixtures):
            frozen.register_fixtures(fixtures,seen)
        if tool=='tetragon':
            def measure(active,namespace,agents):
                frozen.check_tetragon_images(active.out)
                return frozen.compare_roles(active,namespace,lambda _: frozen.comparator_rules(active,namespace,agents),verify_fixtures=verify_fixtures)
            result=frozen.verify_tetragon(arm,chart,check=measure)
        else:
            result=frozen.runtime_condition(arm,snapshot,signer,verify_fixtures)
            row['receipt_appraisal']=rows(arm.out/'transition-verifier.jsonl')[-1]
        row.update(status='observed',matched_expected_effects=result['verified'])
    except BaseException as e:
        row.update(status='interrupted',error=f'{type(e).__name__}: {e}')
        raise
    finally:
        row['finished_utc']=now(); write(arm.out/'condition.json',row)
        outcomes.append(row); write(q/'series-progress.json',outcomes)


def identity_and_isolation(args):
    import direct_series as frozen
    from bootstrap_pilot import Bootstrap,WORKERS
    from verify_tetragon import RUNTIMEGUARD,SELECTOR,verify_isolation
    checkpoint=Bootstrap(args.session/'ssh_config',args.session/'recovery'/'resume-effective-nodes')
    frozen.check_nodes(checkpoint)
    for worker in WORKERS:
        kernel=checkpoint.record(worker+'-kernel',checkpoint.ssh(worker,'uname -r',timeout=15)).strip()
        require(kernel==frozen.input_manifest()['worker_kernel'],f'{worker}: archived kernel changed')
    for label,ns,resource in RUNTIMEGUARD:
        named=checkpoint.kubectl(label+'-resource',f'-n {ns} get {resource} --ignore-not-found -o name')
        pods=checkpoint.kubectl(label+'-pods',f'-n {ns} get pods -o json')
        require(not named.strip() and not json.loads(pods)['items'],'RuntimeGuard workloads remain present')
    current=checkpoint.kubectl('tetragon-resources',f'-n kube-system get pods,daemonsets,deployments -l {SELECTOR} -o json')
    require(not json.loads(current)['items'],'Comparator workload remains present')
    verify_isolation(checkpoint)
    return {p.name:digest(p) for p in sorted(checkpoint.out.glob('*.json'))}


def run(args,chart,seen,checks):
    import direct_series as frozen
    q=args.session/'qualification'; raw=q/'trial-02/runtimeguard'; log=q/'direct-session-recovery.json'
    original=raw/'condition.json'; archived=raw/'pre-recovery-condition.json'
    unchanged={p.name:digest(p) for p in sorted(raw.iterdir()) if p.is_file() and p not in (original,archived)}
    receipt=args.session/'recovery/isolation.json'
    require(receipt.is_file(),'Run the dedicated isolation phase and wait for its receipt before starting this process')
    clean=load(receipt)
    require(clean.get('isolated') is True and (clean['phase'],clean['pair'],clean['tool'])==('isolate',2,'runtimeguard')
            and clean['verified_host_access']==4 and datetime.fromisoformat(clean['started_utc'])<=datetime.fromisoformat(clean['finished_utc'])
            and datetime.fromisoformat(clean['finished_utc'])<=datetime.now(timezone.utc), 'Unexpected isolation receipt')
    preserve(archived,original.read_bytes())
    saved_release=digest(q/'direct-release.json')
    driver=args.driver.resolve(strict=True)
    proof=dict(frozen_commit=COMMIT,adapter_sha256=digest(Path(__file__)),isolation_driver_sha256=digest(driver),
       original_condition='trial-02/runtimeguard/pre-recovery-condition.json',original_condition_sha256=digest(archived),
       original_status=load(archived)['status'],release_sha256=saved_release,preexisting_artifacts_sha256=unchanged,
       verification=checks,events=[])
    def event(stage):
        proof['events'].append(dict(stage=stage,utc=now())); write(log,proof)
    def cleanup(phase):
        require(digest(driver)==proof['isolation_driver_sha256'],'Isolation driver changed during session')
        subprocess.run([sys.executable,'-B',str(driver),'--session',str(args.session),'--azure-dir',str(args.azure_dir),'--phase',phase],check=True)
    event('validated_archived_runtimeguard_observations')
    outcomes=[]; assigned=[(2,'tetragon')]+[(i,t) for i in range(3,11) for t in frozen.condition_order(i)]
    def stop(n,frame):
        raise KeyboardInterrupt(f'Caught signal {n}')
    signal.signal(signal.SIGTERM,stop)
    try:
        proof['isolation_receipt_sha256']=digest(receipt)
        proof['isolation_finished_utc']=clean['finished_utc']
        event('existing_isolation_receipt_accepted')
        proof['read_only_recheck_sha256']=identity_and_isolation(args)
        event('isolation_verified')
        require(all(digest(raw/name)==v for name,v in unchanged.items()) and original.read_bytes()==archived.read_bytes(),
                'An original RuntimeGuard observation changed during isolation')
        row={**load(archived),'status':'observed','finished_utc':now(),'receipt_appraisal':checks['live_journal_summary'],
             'matched_expected_effects':checks['matched_expected_effects'],'resumed_after_collection':True,
             'pre_recovery_condition':'pre-recovery-condition.json','recovery_record':'direct-session-recovery.json'}
        write(original,row); outcomes.append(row); write(q/'series-progress.json',outcomes); event('runtimeguard_condition_closed')
        for pair,tool in assigned:
            run_arm(q,args.session/'ssh_config',args.session/'runtimeguard-snapshot',args.signer,chart,pair,tool,seen,outcomes)
        event('all_assigned_conditions_closed')
    finally:
        signal.signal(signal.SIGTERM,signal.SIG_IGN); signal.signal(signal.SIGINT,signal.SIG_IGN)
        try:
            observed=sum(r['status']=='observed' for r in outcomes)
            summary=dict(protocol='block1-direct-amendment',observed_conditions=observed,distinct_pod_uids=len(seen)-8,
                         frozen_commit=COMMIT,resumed_after_pair2_runtimeguard_collection=True,
                         scheduled_conditions=18,session_complete=observed==18,release_preserved=digest(q/'direct-release.json')==saved_release)
            write(q/'recovered-series-summary.json',summary); event('finalization_started')
        finally:
            cleanup('finalize')
        proof['finalization_receipt_sha256']=digest(args.session/'recovery/finalization.json')
        event('finalization_returned')


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--session',required=True,type=Path); parser.add_argument('--azure-dir',required=True,type=Path)
    parser.add_argument('--signer',required=True,type=Path); parser.add_argument('--driver',type=Path,default=Path(__file__).with_name('r2-restore.py'))
    parser.add_argument('--run',action='store_true',help='Use the recorded session and lifecycle driver. Default validates saved observations offline.')
    args=parser.parse_args(); args.session=args.session.resolve(strict=True); args.azure_dir=args.azure_dir.resolve(strict=True)
    args.signer=args.signer.resolve(strict=True); sys.path.insert(0,str(args.azure_dir))
    if not args.run:
        _,_,checks=validate(args); print(json.dumps(checks,indent=2)); return
    recovery=args.session/'recovery'; recovery.mkdir(mode=0o700,exist_ok=True)
    with (recovery/'resume.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        chart,seen,checks=validate(args); run(args,chart,seen,checks)


if __name__=='__main__':
    main()
