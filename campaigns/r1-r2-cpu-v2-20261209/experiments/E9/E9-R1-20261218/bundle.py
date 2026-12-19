"""Reproduce the E9 reviewer package from the published archives in a new directory."""
import argparse, csv, json, sys
from pathlib import Path
from collections import Counter, defaultdict
import audit_activity, e9_stats, figures, replay, time_audit, timing_association, trends, verify_offline
from replay import check, get

def table(path,rows):
    e9_stats.write_rows(path,list(dict.fromkeys(k for row in rows for k in row)),rows)

def csvrows(f):
    with f.open(encoding='utf8',newline='') as stream:
        return list(csv.DictReader(stream))

def write(path,data):
    path.write_bytes(json.dumps(data,sort_keys=True,allow_nan=False,indent=2).encode()+b'\n')

def inventory(root,dest):
    sessions=[]
    for f in sorted((root/'sessions').glob('*/power.jsonl')):
        rows=[json.loads(line) for line in f.read_bytes().splitlines()]
        begin=rows[0]
        booked=next(r for r in rows if 'hourly' in r)
        release=rows[-1]
        roles=booked['roles']
        check(set(begin['initial'].values())=={'VM deallocated'},'lab not idle at admission')
        check(set(release['confirmed'])==set(roles) and set(release['confirmed'].values())=={'PowerState/deallocated'}
              and release['totals']['pending'] is None,'unreleased reservation')
        setup=(f.parent/'setup.json').exists()
        restored=(f.parent/'restored.json').exists()
        check(not setup or restored,'missing configuration restoration')
        check(any(r.get('action')=='restore' and r.get('rc')==0 for r in rows),'missing restore receipt')
        if setup:
            settings=get(f.parent/'setup.json')
            for n,row in settings['workers'].items():
                check(row['cpu']==8 and len(settings['maps'][n]['hooks'])==6,'wrong CPU count or hooks')
        sessions.append(dict(session=begin['session'],setup_complete=setup,restore_artifact=restored,
            resumed=any('resumed' in r for r in rows),roles=len(roles),start_utc_s=begin['utc'],
            release_utc_s=release['utc'],elapsed_s=release['elapsed'],hourly_estimate_usd=booked['hourly'],
            charge_estimate_usd=release['elapsed']*float(booked['hourly'])/3600,
            deallocated=len(release['confirmed'])))
    table(dest/'reservations.csv',sessions)
    return sessions

def signature_audit(root,dest):
    totals=defaultdict(Counter)
    diagnostics=[]
    with (dest/'verification.jsonl').open('xb') as f, (dest/'exceptions.jsonl').open('xb') as alerts:
        def emit(row):
            if row.get('source')=='cleanup':return
            if row.get('valid') is False or row.get('hash_pair'):
                alerts.write(json.dumps(row,sort_keys=True).encode()+b'\n')
        for path in replay.ordered_attempts(root):
            summary=verify_offline.verify(path.parent,emit)
            f.write(json.dumps(summary,sort_keys=True).encode()+b'\n')
            c=Counter(summary['counts'])
            group=('pilot' if summary['pilot'] else 'formal')+'_'+summary['status']
            totals[group].update(c)
            totals[group]['attempts']+=1
            if group=='formal_ok':
                for key in ('signature_missing','scope_mismatch','disagreements','missing_policy',
                            'orphan_receipt','missing_receipt'):
                    check(c[key]==0,'unresolved '+key+' in '+path.parent.name)
                check(c['compared']>0,'no comparisons')
                diagnostics.append(dict(attempt=summary['attempt'],**c))
    write(dest/'verification_totals.json',totals)
    return {r['attempt']:r for r in diagnostics}

def supplement(root,dest,signatures):
    overlap={r['attempt']:r for r in csvrows(dest/'timing/overlap.csv')}
    activity={r['attempt']:r for r in csvrows(dest/'activity/by_trial.csv')}
    uids=csvrows(dest/'activity/by_uid.csv')
    check(len({r['uid'] for r in uids})==len(uids),'reused UID')
    anchors=defaultdict(list)
    for r in csvrows(dest/'timing/anchors.csv'):anchors[r['attempt']].append(r)
    accepted=[r for r in csvrows(dest/'analysis/trials.csv') if r['status']=='ok']
    check(set(activity)==set(overlap)==set(signatures)==set(anchors)=={r['attempt'] for r in accepted},'divergent inputs')
    measures=[]
    seen=Counter()
    for r in accepted:
        name=r['attempt']
        a=activity[name]
        h=overlap[name]
        v=signatures[name]
        links=anchors[name]
        raw=get(root/'checkpoints'/'verified'/(name+'.json'))
        check(raw['archive_sha256']==a['archive_sha256'],'published receipt mismatch')
        check(raw['issuer_checks']['matched_responses']==raw['issuer_checks']['verified_decisions']
              ==int(r['pods'])+int(r['updates_expected']),'decision responses')
        check(int(r['initial_activation_receipt_ms_n'])==int(r['pods']),'initial activation')
        check(int(r['appraisal_ms_n'])==int(r['report_revisions']),'verifier coverage')
        verifier_valid=int(a['report_revisions'])-int(a['invalid_results'])
        check(int(r['report_revisions'])==int(a['report_revisions']) and not int(a['missing_verdicts'])
              and 0<=int(r['positive_reports'])<=int(r['verified_reports'])<=verifier_valid<=int(r['report_revisions']),
              'inconsistent in-window report counts')
        check(int(r['updates_accepted'])==int(h['updates_by_end'])+int(h['updates_late'])+int(h['updates_unconfirmed']),
              'update classification')
        check(int(r['updates_applied'])==int(r.get('update_activation_receipt_ms_n') or 0),'activation denominator')
        check(int(h['updates_with_signed_receipt'])==int(r.get('update_publication_receipt_ms_n') or 0),
              'publication denominator')
        check(not int(h['missing_activation_marks']),'missing mark')
        check(int(r['achieved_ops'])+int(r['failed_ops'])+int(r['missed_ops'])==int(r['offered_ops']),'operation balance')
        check(all(r[k] for k in ('achieved_ops_s','offered_ops_s','agent_cpu_cores','node_cpu_cores',
              'agent_mem_mib','node_mem_mib','agent_cycles','generated','emitted','dropped','api_calls_per_cycle',
              'cycle_ms_mean','initial_activation_receipt_ms_mean','initial_publication_receipt_ms_mean')),
              'missing endpoint')
        for n in {x['node'] for x in links}:
            check({x['phase'] for x in links if x['node']==n}=={'pre','load','post'},'missing clock phase')
        seen[r['condition']]+=1
        measures.append(dict(condition=r['condition'],slot=r['slot'],attempt=name,requested=int(r['pods']),
            ready=int(a['ready']),eligible=int(a['eligible']),attempts_all_seconds=int(a['attempted_every_eligible']),
            success_any=int(a['successful_any_eligible']),success_any_signed=int(a['successful_any_eligible_signed']),
            success_all=int(r['active_pods']),success_all_signed=int(r['signed_pods']),
            common_s=float(h['guaranteed_seconds']),common_active=int(h['any_success_active']),
            common_signed=int(h['active_and_signed']),offered_per_pod_s=float(r['offered_ops_s'])/int(r['pods']),
            achieved_per_pod_s=float(r['achieved_ops_s'])/int(r['pods']),achieved_s=float(r['achieved_ops_s']),
            failure_pct=100*int(r['failed_ops'])/int(r['attempted_ops']),failed=int(r['failed_ops']),
            skipped=int(r['missed_ops']),event_drops=int(r['dropped']),residual=int(r['counter_residual']),
            updates=int(h['updates']),confirmed_by_end=int(h['updates_by_end']),late=int(h['updates_late']),
            unconfirmed=int(h['updates_unconfirmed']),publication_seen=int(h['updates_with_signed_receipt']),
            update_max_lateness_ms=float(h['max_lateness_ns'])/1e6 if h['max_lateness_ns'] else None,
            in_window_reports=int(r['report_revisions']),bound_signed=int(r['signature_verified_reports']),
            verifier_valid_reports=verifier_valid,valid_outside_binding=verifier_valid-int(r['verified_reports']),
            accepted_reports=int(r['verified_reports']),compliant_reports=int(r['positive_reports']),
            generation_conflicts=v.get('in_window_hash_pair_other_generation',0),
            dropped_probes=sum(int(x['requested'])-int(x['observed']) for x in links),
            widest_anchor_ms=max(int(x['width_ns']) for x in links)/1e6))
    check(sum(r['requested'] for r in measures)==len(uids),'UID denominator')
    table(dest/'deployment.csv',measures)
    supplementary=[]
    for c in figures.ALL:
        rows=[r for r in measures if r['condition']==c]
        if not rows:continue
        for key in list(rows[0])[3:]:
            obs=[r for r in rows if r[key] is not None]
            supplementary.append(dict(condition=c,metric=key,n=len(obs),
                attempts=json.dumps([r['attempt'] for r in obs]),**e9_stats.describe([r[key] for r in obs])))
    table(dest/'deployment_stats.csv',supplementary)
    return dict(conditions=dict(seen),uids=len(uids),slots=len(measures),success_any=sum(r['success_any'] for r in measures),
                common_active=sum(r['common_active'] for r in measures),common_signed=sum(r['common_signed'] for r in measures),
                success_all=sum(r['success_all'] for r in measures),accepted_reports=sum(r['accepted_reports'] for r in measures),
                verifier_valid_reports=sum(r['verifier_valid_reports'] for r in measures),
                compliant_reports=sum(r['compliant_reports'] for r in measures),
                in_window_reports=sum(r['in_window_reports'] for r in measures))

def build(root,dest,pdf=True):
    paths={p.parent for p in (root/'sessions').glob('*/*/slot.json')}
    check(paths=={p.parent for p in replay.ordered_attempts(root)},'attempt without result')
    state=replay.analyze(root,dest)
    audit_activity.audit(root,dest/'activity')
    time_audit.analyze(root,dest/'timing')
    check(timing_association.analyze(dest,dest/'association')==state['evaluable_slots'],'association coverage')
    totals=supplement(root,dest,signature_audit(root,dest))
    figures.render(dest/'analysis',dest/'figures')
    if pdf:
        import pdf_figures
        pdf_figures.export(dest/'figures',dest/'figures')
    lines=trends.analyze(dest/'analysis',dest/'trends')
    if state['complete']:
        sessions=inventory(root,dest)
        check(lines['complete'] and len(totals['conditions'])==16 and set(totals['conditions'].values())=={3},
              'incomplete design')
        totals.update(reservations=len(sessions),estimate_usd=sum(r['charge_estimate_usd'] for r in sessions))
    totals.update(complete=state['complete'],missing_slots=state['missing_slots'],launched=state['launched_attempts'],
                  excluded=len(state['excluded_attempts']),retries=state['retry_attempts'])
    write(dest/'closure.json',totals)
    return totals

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('dest',type=Path)
    p.add_argument('--root',type=Path,default=Path(__file__).resolve().parent)
    p.add_argument('--no-pdf',action='store_true',help='reproduce tables and SVG without ReportLab or fonts')
    args=p.parse_args()
    state=build(args.root,args.dest,not args.no_pdf)
    print(json.dumps(state,sort_keys=True))
    sys.exit(0 if state['complete'] else 2)
