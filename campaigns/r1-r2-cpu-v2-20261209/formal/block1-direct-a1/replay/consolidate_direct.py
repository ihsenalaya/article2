#!/usr/bin/env python3
"""Consolidate the prescheduled direct pairs across the first run and its frozen resumption."""
import argparse
from collections import Counter, defaultdict
import csv
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from types import ModuleType

from independent_direct_check import count_arm, load, read_command, require, rows
from manuscript_direct import truth, report
from partial_direct import partial_endpoints, failed_appraisals, partial_identities

FREEZES = ('d09e13e1db32057c975ce67b5c8b39e780868934','441749166c66b3af3880413366ada4c5420244ca', '49034eb12d2171369b330df1c87973d6fa37e2ea')
PILOT = 'azure/qualification-20261209/mixed-roles-20261210T0740Z/qualification/runtimeguard/mixed-role-workloads.json'
ATTEMPT_FIELDS = ('trial','tool','phase','worker','role','operation','expected_permit','pod_uid','started_utc')
SOURCES = {'attempts.csv':('attempt_source','effect_source'), 'outcomes.csv':(), 'receipts.csv':(), 'partial-attempts.csv':()}


def frozen(camp, commit, file):
    repo = camp.parents[1]
    path = (camp/file).relative_to(repo)
    return subprocess.check_output(['git','-C',repo,'show',f'{commit}:{path}'])


def check_releases(camp, records, replay, verifier):
    releases = []
    for i, record in enumerate(records):
        release = replay.read_release(record,verifier)
        commit = release['frozen_commit']
        require(commit==FREEZES[i] and release['scheduled_pairs']==list(range((1,2,6)[i],11)), 'Release or assignment differs from the recorded freezes')
        raw_inputs = frozen(camp,commit,'protocol/direct-inputs.json')
        require(sha256(raw_inputs).hexdigest()==release['inputs_sha256'], 'Input manifest digest disagrees with release')
        if i:
            for k in ('protocol','amendment_sha256','inputs_sha256','binary_sha256'):
                require(release[k]==releases[0][k],f'{k}: frozen experimental inputs differ')
        releases.append(release)
    if len(releases)==3:
        repo=camp.parents[1]; base=str(camp.relative_to(repo))+'/'
        changed=subprocess.check_output(['git','-C',repo,'diff','--name-only',FREEZES[1],FREEZES[2]],text=True).splitlines()
        require(set(changed)=={base+f for f in ('SHA256SUMS','azure/direct_series.py','azure/qualify_mixed_roles.py','protocol/block1-direct-pair6.md')}, 'Unexpected changes in third freeze')
    reference_files=('azure/analyze_direct_repetitions.py','azure/replay_mixed_roles.py','azure/qualify_mixed_roles.py',
        'azure/verify_direct_ops.py','azure/replay_tetragon_fixture_attribution.py','scripts/replay_receipt_journal.py',
        'scripts/appraise_evidence.py','scripts/follow_evidence.py')
    hashes = {}
    for file in reference_files:
        data=frozen(camp,FREEZES[0],file)
        if file!='azure/qualify_mixed_roles.py':
            require((camp/file).read_bytes()==data, f'Local replay component differs from frozen revision: {file}')
        for release in releases[1:]:
            if file!='azure/qualify_mixed_roles.py' or release['frozen_commit']!=FREEZES[2]:
                require(data==frozen(camp,release['frozen_commit'],file),f'Replay component changed across freezes: {file}')
        hashes[file]=sha256(data).hexdigest()
    manifest = json.loads(frozen(camp,FREEZES[0],'protocol/direct-inputs.json'))
    return releases, manifest, hashes


def check_observations(directory, trial, tool, tables, check_proofs):
    original, uids, info = count_arm(directory,trial,tool,check_proofs)
    indexed = {}
    for r in tables['attempts.csv']:
        if (r['trial'],r['tool'])==(trial,tool):
            key=tuple(r[k] for k in ATTEMPT_FIELDS)
            require(key not in indexed,'Repeated extracted observation')
            indexed[key]=tuple(truth(r[k]) for k in ('syscall_success','effect_observed','matched'))
    require(len(original)==len(indexed) and all(indexed.get(r[:-3])==r[-3:] for r in original),'Independent reconstruction differs from attempt table')
    agg = defaultdict(Counter)
    for r in original:
        for k,value in zip(('observed','syscall_success','effect_present','matched'),(1,*r[-3:])):
            agg[r[:7]][k] += int(value)
    for r in tables['outcomes.csv']:
        if (r['trial'],r['tool'])==(trial,tool):
            key = tuple(r[k] for k in ATTEMPT_FIELDS[:7]); counts=agg.pop(key)
            require(all(int(r[k])==v for k,v in counts.items()),'Independent reconstruction differs from outcome table')
    require(not agg,'Missing outcome strata')
    live = info['live_verdict_inventory']
    if live:
        receipts=[r for r in tables['receipts.csv'] if r['trial']==trial]
        require(len(receipts)==live['live_appraisals'] and sum(truth(r['valid']) for r in receipts)==live['live_valid'] and
                sum(truth(r['valid']) and truth(r['binding_matches']) for r in receipts)==live['live_valid_and_bound'] and
                len({r['pod_uid'] for r in receipts if truth(r['valid'])})==live['distinct_uids_with_live_valid_verdict'] and
                Counter(r['conformance'] for r in receipts)==live['conformance_counts'], 'Archived live verdict inventory differs from cryptographic replay')
    return uids, info


def unappraised(directory, trial, source, arm, current, previous):
    from appraise_evidence import evidence_policy_key, policy_key
    from follow_evidence import OBJECT_EVENTS
    live = rows(directory/'transition-verifier.jsonl')
    evidence = rows(directory/'transition-evidence-watch.jsonl')
    policies = {policy_key(r['object']) for r in rows(directory/'transition-policy-watch.jsonl') if r['type'] in OBJECT_EVENTS}
    journal=live[-1]
    require(journal['event']=='journal_summary','Missing closing verifier summary')
    uncovered=set(arm['proof']['signed_receipts_without_verdict'])
    result=[]
    for line,r in enumerate(live,1):
        if r.get('evidence_line') not in uncovered:
            continue
        n=r['evidence_line']; obj=evidence[n-1]['object']; s=obj['status']
        namespace,name,generation,policy_hash=evidence_policy_key(obj)
        uid=s['podUID']
        require((r['pod_uid'],r['payload_digest'])==(uid,s['signature']['payloadDigest']), 'Unappraised receipt identity differs')
        same_ref=sorted(h for ns,nm,gen,h in policies if (ns,nm,gen)==(namespace,name,generation))
        result.append(dict(trial=trial,source_record=source,evidence_line=n,verifier_line=line,status=r['status'],
              evidence_source=f'{source}/{trial}/runtimeguard/transition-evidence-watch.jsonl',
              verifier_source=f'{source}/{trial}/runtimeguard/transition-verifier.jsonl',
              pod_uid=uid,uid_origin=trial if uid in current else previous.get(uid,'unlinked'),
              decision_id=s.get('decisionID'),policy_ref_namespace=namespace,policy_ref_name=name,generation=generation,
              receipt_policy_hash=policy_hash,observed_policy_hashes_same_ref='|'.join(same_ref),
              exact_policy_in_closed_journal=(namespace,name,generation,policy_hash) in policies,
              issued_at=s['signature']['issuedAt'],evidence_sequence=r['evidence_sequence'],payload_digest=r['payload_digest']))
    require(Counter(x['evidence_line'] for x in result)==Counter(sorted(uncovered)), 'Unappraised signed rows differ from raw live verifier entries')
    require(sum(x['status']=='matching_policy_missing' for x in result)==journal['missing_policy'],'Missing policy count differs from verifier summary')
    return result,journal


def restored_condition(record,raw,condition,arm,source):
    """Check preserved provenance against the original session or its digest-verified public export."""
    require(raw.relative_to(record).as_posix()=='trial-02/runtimeguard' and condition['status']=='observed', 'Unexpected recovered condition')
    origin=raw/'pre-recovery-condition.json'; ledger=load(record/'direct-session-recovery.json'); previous=load(origin)
    require(ledger['frozen_commit']==FREEZES[1] and previous=={'pair':2,'tool':'runtimeguard','status':'started','started_utc':condition['started_utc']}
            and ledger['original_status']=='started' and ledger['original_condition']==origin.relative_to(record).as_posix(), 'Recovered original condition differs')
    require(sha256(origin.read_bytes()).hexdigest()==ledger['original_condition_sha256'] and
            sha256((record/'direct-release.json').read_bytes()).hexdigest()==ledger['release_sha256'], 'Pre-recovery condition or release changed')
    export_index=record.parent/'export-manifest.json'
    exported={r['path']:r for r in load(export_index)['files']} if export_index.exists() else None
    def verify(path,expected):
        if exported is None:
            require(path.is_file() and sha256(path.read_bytes()).hexdigest()==expected,'Original recovery source digest differs')
        else:
            entry=exported.get(path.relative_to(record.parent).as_posix())
            if entry:
                require(path.is_file() and sha256(path.read_bytes()).hexdigest()==entry['sha256'] and entry['source_sha256']==expected,
                        'Original/export recovery inventory differs')
            else:
                require(not path.exists(),'Recovery export inventory lacks an existing file')
    inventory=ledger['preexisting_artifacts_sha256']
    require({'mixed-role-workloads.json','mixed-role-summary.json','transition-evidence-watch.jsonl','transition-policy-watch.jsonl','transition-verifier.jsonl'}<=set(inventory),
            'Recovery ledger lacks a direct measurement or journal fingerprint')
    for name,val in inventory.items():
        require(Path(name).name==name, 'Unexpected source name in recovery ledger'); verify(raw/name,val)
    isolation=record.parent/'recovery/isolation.json'
    verify(isolation,ledger['isolation_receipt_sha256'])
    require(load(isolation)['isolated'] is True and load(isolation)['finished_utc']==ledger['isolation_finished_utc'], 'Missing confirmed isolation')
    for name,val in ledger['read_only_recheck_sha256'].items():
        require(Path(name).name==name,'Unexpected recheck artifact name')
        verify(record.parent/'recovery/resume-effective-nodes'/name,val)
    stages=[e['stage'] for e in ledger['events']]
    require(stages[:4]==['validated_archived_runtimeguard_observations','existing_isolation_receipt_accepted','isolation_verified','runtimeguard_condition_closed'],
            'Missing verified recovery and isolation milestones')
    verified=ledger['verification']; result=arm.get('proof',{})
    require(verified['attempts']==arm['attempts_replayed'] and verified['matched_expected_effects']==arm['expected_effects_matched'] and
            verified['live_journal_summary']==arm['live_journal_summary'] and verified['unappraised_evidence_lines']==result['signed_receipts_without_verdict'] and
            min(verified['seconds_from_last_attempt_to_watch_stop'].values())>=65 and
            verified['appraised_current_uids']==sorted(result['accepted_pod_uids']), 'Recovered data differ from the independent replay')
    return dict(pre_recovery_status=previous['status'],closure_after_resumption=True,pre_recovery_condition=f'{source}/trial-02/runtimeguard/{origin.name}',
                recovery_ledger=f'{source}/direct-session-recovery.json',adapter_sha256=ledger['adapter_sha256'],
                isolation_finished_utc=ledger['isolation_finished_utc'],condition_finished_utc=condition['finished_utc'])


def main(camp,records,out,verifier):
    require(1<=len(records)<=3,'Supply qualification directories in collection order')
    sys.path.insert(0,str(camp/'azure'))
    # The third coordinator records observation failures. Replay uses the original phase definitions in every session.
    path=camp/'azure/qualify_mixed_roles.py'; module=ModuleType('qualify_mixed_roles'); module.__file__=str(path)
    sys.modules[module.__name__]=module
    exec(compile(frozen(camp,FREEZES[0],'azure/qualify_mixed_roles.py'),str(path),'exec'),module.__dict__)
    import analyze_direct_repetitions as replay
    releases,manifest,replay_hashes=check_releases(camp,records,replay,verifier)
    pilot={f['uid']:'historical-pilot' for f in json.loads(frozen(camp,FREEZES[0],PILOT))}
    known=pilot.copy(); key_digests=set(); saved={}; summaries=[]; conditions=[]; missing=[]; audits={}
    tables={file:[] for file in SOURCES}; retry_tables={file:[] for file in SOURCES}; image=manifest['fixture_image_id']
    retry_pair=None; retry_missing=[]; retry_conditions=[]; partial=[]; retry_partial=[]; rejected=[]; retry_rejected=[]
    out.mkdir(parents=True,exist_ok=False)
    for idx,record in enumerate(records,1):
        source=f'session-{idx:02d}/qualification'; stage=out/f'session-{idx:02d}-replay'
        record=record.resolve()
        replay.analyze(record,stage,verifier)
        # A failed reader can embed an absolute host path in its exception. Preserve the error using the public record label.
        summary_file=stage/'summary.json'
        summary_file.write_text(summary_file.read_text().replace(str(record),source))
        replayed=load(summary_file)
        require(replayed['release_error'] is None,'Unverified source freeze')
        summaries.append(replayed)
        progress_file=record/'series-progress.json'
        progress={(r['pair'],r['tool']):r for r in load(progress_file)} if progress_file.exists() else {}
        local={}
        for file in SOURCES:
            local[file]=[]
            if (stage/file).is_file():
                with (stage/file).open(newline='') as stream:
                    local[file]=list(csv.DictReader(stream))
            if file=='attempts.csv':
                for r in local[file]:
                    for field in SOURCES[file]:
                        r[field]=f"{source}/{r['trial']}/{r[field]}"
            elif file=='receipts.csv':
                for r in local[file]: r['source_directory']=f"{source}/{r['trial']}/runtimeguard"
            if file=='partial-attempts.csv':
                for r in local[file]: r['source']=f"{source}/{r['trial']}/{r['tool']}/{r['source']}"
            for r in local[file]:
                destination=retry_tables if idx==3 and r['trial']=='trial-06' else tables
                destination[file].append(r)
        for p in replayed['trials']:
            trial=p['trial']; number=int(trial[-2:]); root=record/trial
            if not root.is_dir(): continue
            allowed=(idx==1 and number==1) or (idx==2 and 2<=number<=6) or (idx==3 and 6<=number<=10)
            is_retry=idx==3 and number==6
            require(allowed and (trial not in saved or is_retry),'Overlapping or misassigned trial directories')
            if is_retry:
                require(trial in saved and not saved[trial]['paired_functional_complete'],'Missing original incomplete pair 6')
                retry_pair=p
            else:
                saved[trial]=p
            p['frozen_replay_paired_functional_complete']=p['paired_functional_complete']
            for tool,arm in p['arms'].items():
                raw=root/tool
                if not raw.is_dir(): continue
                condition=load(raw/'condition.json') if (raw/'condition.json').is_file() else {}
                entry=progress.get((number,tool),{})
                if condition and entry:
                    require(entry==condition,'Progress log and raw condition differ')
                arm['progress_log_present']=bool(entry)
                arm['frozen_replay_functional_complete']=arm['functional_complete']
                if arm['attempts_replayed']==48:
                    uids,info=check_observations(raw,trial,tool,local,'proof' in arm)
                    require(len(uids)==4 and not uids.intersection(known),'Missing or reused workload UID')
                    require({f['image_id'] for f in load(raw/'mixed-role-workloads.json')}=={image},'Fixture image differs from frozen input')
                    audits[('retry/' if is_retry else '')+f'{trial}/{tool}']=info
                else:
                    uids=set()
                    if (raw/'mixed-role-workloads.json').is_file():
                        try:
                            fixtures=replay.identities(raw,tool)
                        except replay.ERRORS as e:
                            arm['partial_policy_identity_error']=str(e).replace(str(record),source)
                            try:
                                fixtures=partial_identities(raw,tool)
                            except replay.ERRORS as issue:
                                arm['partial_identity_error']=str(issue).replace(str(record),source); fixtures={}
                        if fixtures:
                            uids=set(fixtures)
                            require(len(uids)==4 and not uids.intersection(known) and {f['image_id'] for f in fixtures.values()}=={image}, 'Partial arm identity reuse or image mismatch')
                            independent_fx=partial_identities(raw,tool)
                            require(set(independent_fx)==uids and all(independent_fx[u]['cgroup_id']==fixtures[u]['cgroup_id'] for u in uids), 'Independent partial Pod identity differs')
                            inv,endpoint=partial_endpoints(raw,trial,tool,source,fixtures)
                            arm['partial_endpoint_inventory']=endpoint; (retry_partial if is_retry else partial).extend(inv)
                            required=['transition-verifier.jsonl','transition-policy-watch.jsonl','transition-evidence-watch.jsonl','transition-agent-public-key.hex']
                            if tool=='runtimeguard' and all((raw/name).is_file() for name in required):
                                try:
                                    proof,parts=replay.evidence(raw,fixtures,trial,verifier,raw/required[-1])
                                except replay.ERRORS as e:
                                    arm['partial_receipt_replay_error']=str(e).replace(str(record),source)
                                else:
                                    arm['proof']=proof
                                    for item in parts:
                                        row={k:str(v) if v is not None else '' for k,v in item.items()}
                                        row['source_directory']=f'{source}/{trial}/{tool}'
                                        local['receipts.csv'].append(row); (retry_tables if is_retry else tables)['receipts.csv'].append(row)
                            audits[('retry/' if is_retry else '')+f'{trial}/{tool}']={'partial_observation_inventory':endpoint}
                if tool=='runtimeguard' and 'proof' in arm:
                    key_digests.add(sha256(bytes.fromhex((raw/'transition-agent-public-key.hex').read_text().strip())).hexdigest())
                    absent,journal=unappraised(raw,trial,source,arm,uids,known); (retry_missing if is_retry else missing).extend(absent)
                    (retry_rejected if is_retry else rejected).extend(failed_appraisals(raw,trial,source))
                    arm['closed_journals']=journal['closed_journals']; arm['live_journal_summary']=journal
                    if idx==1 and trial=='trial-01':
                        require({r['evidence_line'] for r in absent}=={52,54,56,58} and {r['pod_uid'] for r in absent}==set(pilot)
                            and all(r['status']=='matching_policy_missing' and r['uid_origin']=='historical-pilot' and
                                    not r['exact_policy_in_closed_journal'] and r['observed_policy_hashes_same_ref'] and r['evidence_sequence']==2 for r in absent),
                                'First-pair uncaptured policy row provenance differs from documented event')
                        require(arm['errors']==['driver did not close the recorded condition as observed'] and condition.get('status')=='interrupted' and
                                condition['error']=='RuntimeError: The live verifier did not finish with two closed journals' and
                                'ExecMainStatus=2' in read_command(raw/'transition-verifier-final-state.json').splitlines() and
                                journal['closed_journals']==['evidence','policy'] and not journal['complete'] and
                                (journal['appraised'],journal['accepted'],journal['missing_policy'],journal['rejected'],journal['warnings'],journal['verifier_errors'])==(20,20,4,0,0,0),
                                'Interruption differs from documented post-workload closure event')
                        arm['functional_complete']=arm['tcp_observer_complete'] and arm['controls_ok'] and all(arm['overlap'].values())
                        arm['post_collection_assessment']='Preserved interruption after the endpoint files and two journal closure records. Retained endpoint coverage based on independent raw row reconstruction.'
                known.update({uid:(('retry/' if is_retry else '')+f'{trial}/{tool}') for uid in uids})
                recovery={}
                if condition.get('resumed_after_collection'):
                    recovery=restored_condition(record,raw,condition,arm,source)
                    arm['operational_recovery']=recovery
                scoped=[r for r in local['receipts.csv'] if r['trial']==trial and truth(r['valid']) and truth(r['binding_matches'])]
                bound_uids=len({r['pod_uid'] for r in scoped}) if 'proof' in arm else None
                arm['four_current_uids_valid_and_bound']=bound_uids==4 if 'proof' in arm else None
                (retry_conditions if is_retry else conditions).append(dict(trial=trial,tool=tool,attempt_id=f'session-{idx:02d}/{trial}/{tool}',
                   analysis_assignment='supplementary pair 6' if is_retry else 'first attempt',source_record=source,frozen_commit=releases[idx-1]['frozen_commit'],
                   condition_source=f'{source}/{trial}/{tool}/condition.json',driver_status=condition.get('status'),driver_error=condition.get('error'),
                   original_driver_status=recovery.get('pre_recovery_status',condition.get('status')),
                   driver_recovery_record=recovery.get('recovery_ledger'),driver_condition_before_recovery=recovery.get('pre_recovery_condition'),
                   original_functional_complete=arm['frozen_replay_functional_complete'],endpoint_complete=arm['functional_complete'],
                   attempts=arm['attempts_replayed'],expected_outcomes_matched=arm['expected_effects_matched'],
                   journal_complete=arm.get('proof',{}).get('journal_complete'),uids_with_valid_receipt=len(arm.get('proof',{}).get('accepted_pod_uids',[])) if 'proof' in arm else None,
                   uids_with_valid_bound_receipt=bound_uids))
            p['paired_functional_complete']=not p['errors'] and all(a['functional_complete'] for a in p['arms'].values())
    require('trial-01' in saved and len(pilot)==4 and all(saved['trial-01']['arms'][tool].get('attempts_replayed')==48 for tool in replay.TOOLS),
            'Missing the documented source for the first pair')
    require(len(key_digests)<=1,'Signing keys differ across runs')
    trials=[saved.get(p['trial'],p) for p in summaries[0]['trials']]
    completed=sum(p['paired_functional_complete'] for p in trials); original=sum(p.get('frozen_replay_paired_functional_complete',False) for p in trials)
    covered=sum(p['paired_functional_complete'] and p['arms']['runtimeguard'].get('complete_bound_valid_proof_coverage',False) for p in trials)
    summary=dict(kind=('three-freeze' if len(records)==3 else 'two-freeze')+' direct experiment endpoint reconciliation',planned_pairs=10,paired_functional_complete=completed,
        frozen_replay_paired_functional_complete=original,pairs_with_complete_function_and_proofs=covered,pairs_with_any_raw_arm=sum(any(a['raw_present'] for a in t['arms'].values()) for t in trials),
        paired_conditions_observed_without_post_collection_recovery=sum(t.get('frozen_replay_paired_functional_complete',False) and not any('operational_recovery' in a for a in t['arms'].values()) for t in trials),
        conditions_closed_after_recovery=sum(bool(r['driver_recovery_record']) for r in conditions),
        pairs_missing_or_inconclusive=10-completed,trials=trials,releases=releases,public_key_fingerprints_sha256=sorted(key_digests),
        frozen_replay_components_sha256=replay_hashes,
        runtimeguard_pairs_with_four_current_uids_valid_and_bound=sum(r['tool']=='runtimeguard' and r['uids_with_valid_bound_receipt']==4 for r in conditions),
        runtimeguard_complete_appraisal_journals=sum(r['journal_complete'] is True for r in conditions),
        replayed_receipt_rows=len(tables['receipts.csv']),valid_replayed_receipts=sum(truth(r['valid']) for r in tables['receipts.csv']),
        replayed_receipts_binding_valid=sum(truth(r['valid']) and truth(r['binding_matches']) for r in tables['receipts.csv']),
        replayed_receipts_signed_leaf=sum(truth(r['signed_is_leaf']) for r in tables['receipts.csv']),
        replayed_receipts_by_conformance=dict(Counter(r['conformance'] for r in tables['receipts.csv'])),
        current_fixture_uids_independently_checked=sum(not label.startswith('retry/') for uid,label in known.items() if uid not in pilot),
        all_attempt_fixture_uids_verified=len(known)-len(pilot),matching_policy_missing=sum(r['status']=='matching_policy_missing' for r in missing))
    primary6=saved.get('trial-06',{}).get('arms',{}).get('runtimeguard',{})
    summary['original_pair6_partial']=primary6.get('partial_endpoint_inventory')
    summary['third_freeze_note_sha256']=sha256(frozen(camp,FREEZES[2],'protocol/block1-direct-pair6.md')).hexdigest() if len(records)==3 else None
    def accounting(tab,parts,assigned):
        full=tab['attempts.csv']; captured=len(full)+sum(x['raw_return_recorded'] for x in parts)
        return dict(planned_direct_operations=assigned*48,fully_reconstructed_arm_attempts=len(full),
            raw_returns_from_partial_arms=sum(x['raw_return_recorded'] for x in parts),all_raw_returns_captured=captured,
            unrecorded_or_unobserved_planned_returns=assigned*48-captured,
            known_effect_observations_in_partial_arms=sum(x['local_effect_matches'] is not None for x in parts),
            successful_syscall_returns_in_fully_recorded_arms=sum(truth(x['syscall_success']) for x in full),
            successful_syscall_returns_in_partial_arms=sum(x['syscall_success'] is True for x in parts),
            observed_effects_in_fully_recorded_arms=sum(truth(x['effect_observed']) for x in full))
    summary['primary_operation_accounting']=accounting(tables,partial,20)
    summary['supplementary_pair6_complete']=bool(retry_pair and retry_pair['paired_functional_complete'])
    summary['planned_pairs_with_interpretable_attempt_including_retry']=completed+int(summary['supplementary_pair6_complete'])
    retry_rg=retry_pair['arms']['runtimeguard'] if retry_pair else {}
    summary['retry']=dict(pair=6,complete_appraisal_journal=retry_rg.get('proof',{}).get('journal_complete'),
         four_current_uids_valid_and_bound=retry_rg.get('four_current_uids_valid_and_bound'),
         pairs_with_complete_function_and_proofs=int(bool(retry_pair and retry_pair['paired_functional_complete'] and retry_rg.get('complete_bound_valid_proof_coverage'))),
         assigned_once=len(records)==3,record='session-03/qualification' if len(records)==3 else None,
         trial=retry_pair,paired_functional_complete=summary['supplementary_pair6_complete'],replayed_receipts=len(retry_tables['receipts.csv']),
         operation_accounting=accounting(retry_tables,retry_partial,2) if len(records)==3 else None,
         valid_receipts=sum(truth(r['valid']) for r in retry_tables['receipts.csv']),matching_policy_missing=sum(r['status']=='matching_policy_missing' for r in retry_missing))
    base_files={**tables,'condition-provenance.csv':conditions,'unappraised-receipts.csv':missing,'partial-endpoints.csv':partial,'rejected-receipts.csv':rejected}
    repeat_files={**retry_tables,'condition-provenance.csv':retry_conditions,'unappraised-receipts.csv':retry_missing,
                  'partial-endpoints.csv':retry_partial,'rejected-receipts.csv':retry_rejected}
    for file,data in base_files.items(): replay.put_csv(out/file,data)
    for file,data in repeat_files.items(): replay.put_csv(out/('retry-'+file),data)
    replay.put_json(out/'summary.json',summary); replay.put_json(out/'independent-audit.json',audits)
    report(out,out/'manuscript')
    text=(f'First-attempt paired endpoint data were interpretable for {completed}/10 planned repetitions. The frozen analyzer classified {original}/10 pairs as complete using their final saved condition flags. '
        f'Complete live appraisal journals plus coverage of all four current workload identities and paired endpoint data were available in {covered}/10. '
        f'The independent reconstruction compared {len(tables["attempts.csv"])} recorded returns and observed effects, using the complete arm files. The primary records identify {summary["current_fixture_uids_independently_checked"]} distinct fixture UIDs, including partially observed arms. '
        f'The verifier recorded {summary["matching_policy_missing"]} signed watch revisions with a missing matching policy across the available runs. '
        'Their identities, referenced policies, digests and evidence line numbers are in unappraised-receipts.csv. '
        'The first four such revisions belonged to the historical pilot. The live verifier returned no cryptographic verdict for those four. '
        'The original first RuntimeGuard condition is preserved as interrupted. Its before/after attempts, observers, positive controls and overlapping role windows support the endpoint analysis. '
        'The receipt table retains all appraised verdicts including signature validity, conformance, binding to an applied cgroup, and exact leaf identity.\n')
    if summary['conditions_closed_after_recovery']:
        text += ('The pair-2 RuntimeGuard condition first recorded started. Its preserved measurements and two explicitly closed watches were independently revalidated. '
                 'The resumed coordinator closed the condition after verified cluster isolation without repeating its workload. '
                 f"{summary['paired_conditions_observed_without_post_collection_recovery']}/10 pairs had complete frozen classifications without an operational recovery or an endpoint review.\n")
    if summary['original_pair6_partial']:
        part=summary['original_pair6_partial']
        text += (f"Primary pair 6 remains incomplete. The first RuntimeGuard arm preserves {part['raw_returns']}/48 raw returns with {part['missing_raw_returns']} missing, "
                 f"{part['local_effect_observations']} independent local effect observations, and {part['raw_network_returns_without_receiver']} returned TCP operations without a final receiver log. "
                 'The original Tetragon arm was unobserved. Observer command failures and individual scheduled slots are retained in the summary and partial-endpoints.csv. '
                 'A rejected appraisal is recorded in rejected-receipts.csv with the archived verifier check and verification time.\n')
    if len(records)==3:
        text+=f"The single supplementary pair-6 attempt is reported separately. It supplied {int(summary['supplementary_pair6_complete'])}/1 interpretable pair. Across first and supplementary attempts, {summary['planned_pairs_with_interpretable_attempt_including_retry']}/10 planned pair labels had interpretable measurements.\n"
    (out/'report.md').write_text('# Direct permissions across the recorded releases\n\n'+text)
    print(text)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--campaign',type=Path,required=True); p.add_argument('--record',action='append',type=Path,required=True)
    p.add_argument('--out',type=Path,required=True); p.add_argument('--verifier',type=Path)
    a=p.parse_args(); camp=a.campaign.resolve(); main(camp,a.record,a.out,a.verifier or camp.parents[1]/'operator/bin/r1r2-verify-evidence')
