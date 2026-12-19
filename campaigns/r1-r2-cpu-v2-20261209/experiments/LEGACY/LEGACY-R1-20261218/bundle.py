"""Rebuild all LEGACY tables and the publication figure from the frozen archive."""
from pathlib import Path
import argparse, csv, gzip, hashlib, json, tempfile
from clocks_legacy import TOOLS
import assess, plan, profile_check, statistics_legacy as stats, legacy_verify
from replay import check, get, export, digest
from assess import stream, A
BASE=Path(__file__).resolve().parent
FIRST='20261218T222644Z-solo'
ROLES={A,'runtimeguard-pilot','runtimeguard-control-plane'}
VERIFIER='46d155d7484dbb70e96876431c97eed945d2dc869012285c413528ef804e0566'
def write(path,doc):
    with path.open('xb') as f:f.write(json.dumps(doc,indent=2,sort_keys=True,allow_nan=False).encode()+b'\n')

def reservation(root):
    power=list(stream(root/'power.jsonl'))
    begin,release=power[0],power[-1]
    lease,=[r for r in power if 'reservation' in r]
    check(begin['session']==root.name and set(begin['initial'].values())=={'VM deallocated'}
          and set(lease['roles'])==ROLES and lease['reservation']=='LEGACY','reservation')
    check(set(release['confirmed'])==ROLES and set(release['confirmed'].values())=={'PowerState/deallocated'}
          and release['totals']['pending'] is None and release['elapsed']<=lease['limit'],'power release')
    check(all(r['views']['runtimeguard-worker-b']=='VM deallocated' for r in power if 'views' in r),'extra worker')
    restored=any(r.get('action')=='restore' and r['rc']==0 for r in power)
    if root.name!=FIRST:
        check(restored,'restoration failed')
    return dict(session=root.name,restore_passed=restored,roles=len(ROLES),deallocated=len(release['confirmed']),
                opened_epoch=begin['utc'],released_epoch=release['utc'],elapsed_s=release['elapsed'],
                hourly_usd=lease['hourly'],estimate_usd=release['elapsed']*float(lease['hourly'])/3600)

def environment(root):
    pre=get(root/'preflight.json')
    images=get(BASE/'images.json')
    setup=get(root/'setup.json')
    check(pre['pilot_sha256']==digest((BASE/'pilot.py').read_bytes()) and pre['verifier_sha256']==VERIFIER
          and pre['app']==images['busybox'] and set(pre['nodes'])=={A,'runtimeguard-control-plane'},'preflight')
    check(setup['session']==root.name and setup['node']['cpu']==8 and setup['node']['pods']==110
          and setup['agent']['image']==images['agent'] and setup['leader']['image']==images['manager']
          and len(setup['tracepoints'])==4 and '--poll-interval=5s' in setup['flags']
          and '--evidence-interval=30s' in setup['flags'] and '--lsm-path=/dev/null' in setup['flags'],'profile')
    check(setup['masks']==['0-1']*(4 if root.name==FIRST else 5),'setup masks')
    source=get(root/'clocks/admission.json')
    replay=assess.replay_private_clocks.summarize(source)
    checked=assess.anchor(source['observations'][0],replay['nodes'][A])
    check(replay==get(root/'clocks/admission-summary.json') and
          checked==get(root/'clocks/admission-anchors.json')[A] and
          checked['worker_boot_id']==setup['node']['boot'],'admission time')
    return setup,checked

def restored_profile(root,profile):
    final=get(root/'restored.json')
    orig=final['original_template']
    check(orig['original']==orig['sha256']==get(root/'setup.json')['patch']['original']
          and final['worker']['boot']==profile['boot_id'] and final['worker']['cpu']==8,'original setup')
    profile['attempts'].sort(key=lambda run:run['samples'][0]['seq'])
    if root.name==FIRST:
        check(len(profile['attempts'])==1 and set(final['failures'])=={'mask','profile'},'first calibration record')
        failed=[]
        for scan in profile['attempts'][0]['samples']:
            failed.extend(t for t in scan['tasks'] if t['mask']!='0-1')
        check(len(failed)==112 and len({t['tid'] for t in failed})==7 and
              all(t['mask']=='0-7' and t['cgroup']=='/redacted/'+digest(b'/azure.slice/walinuxagent.service')
                  for t in failed),'first calibration diagnosis')
        try:profile_check.validate(profile,acquisition=True)
        except ValueError as exc:
            check(str(exc)=='thread affinity outside profile','first rejection cause')
            return dict(session=root.name,status='excluded_calibration',reason=str(exc),out_of_profile=len(failed))
        raise ValueError('rejected calibration accepted')
    check(final['mask']==final['configured']==['0-7']*5 and not final.get('failures'),'restoration')
    profile['restored']=get(root/'restored-profile.json')
    for photo in [profile['baseline'],profile['restored']]:
        check(photo['initial']['azure_mask']=='0-7','unrestricted guest group')
    for run in profile['attempts']:
        check(all(photo['initial']['azure_mask']=='0-1' for photo in run['samples']),'guest group')
    return profile_check.validate(profile)

def evidence(dir,folder,setup,obs,rec):
    slot=get(dir/'slot.json')
    events=list(stream(folder/'pilot.jsonl'))
    worker=list(stream(folder/'worker.jsonl'))
    pilot,=[e for e in events if e['kind']=='pilot']
    start,=[e['mono_ns'] for e in events if e['kind']=='origin']
    end,=[e['mono_ns'] for e in events if e['kind']=='closed']
    freeze,=[e for e in events if e['kind']=='freeze']
    check(worker[-1]['boot_id']==setup['node']['boot'] and pilot['boot']==obs['pilot_boot_id'],'boot')
    check(worker[-1]['unobserved_cids']==[] and all(x['processes']==[] and not x['containers']
          for x in [next(r for r in worker if r['kind']=='inventory')]),'empty initial CRI')
    check(get(folder/'api-before.json')['occupancy'] and
          all(o['namespace']!=slot['namespace'] for o in get(folder/'api-before.json')['occupancy']),'occupancy')
    seen=[r for r in events if r['kind']=='created']
    issued=[tuple(row) for r in events if r['kind']=='batch' for row in r['items']]
    replies=[r for r in events if r['kind'] in ('initial','decision_failed')]
    ids={r['name']:r['uid'] for r in seen}
    check(len(set(issued))==len(issued)==len(replies)
          and set(issued)=={(r['name'],ids[r['name']],r['version']) for r in replies},'decision roster')
    m=rec['metrics']
    if rec.get('issuer'):
        signer=rec['issuer']
        check(signer['attempt']==dir.name and signer['session']==dir.parent.name and signer['slot']==slot['slot']
              and signer['created']==len(seen) and signer['verified_decisions']==len(issued)
              and signer['accepted']==sum(200<=r['status']<300 for r in replies),'issuer cross-check')
    load=0
    links=[]
    for c in m['clocks']:
        src=get(folder/'clocks'/(c['label']+'.json'))
        check(src['tools_sha256']=={p:digest((BASE/p).read_bytes()) for p in TOOLS},'clock source')
        times=[x for x in src['observations'][0]['samples'] if 't4' in x]
        load+=sum(start<=x['t1']['monotonic_ns']<=x['t4']['monotonic_ns']<=end for x in times)
        if 'e4' in m:
            a,b=m['e4']['window_ns']
            links.extend(t for t in times if a<=t['t2']['monotonic_ns']<=t['t3']['monotonic_ns']<b)
    check(m['clocks'][0]['pilot_mono_ns']<=start and m['clocks'][-1]['pilot_mono_ns']>=end,'clock phases')
    if 'e4' in m:
        check(links and m['watch']['freeze_to_window_ns'][1]>=m['watch']['freeze_to_window_ns'][0],'hold clock phases')
        proof={x['uid']:x for x in m['lifecycles']}
        check(set(proof)==set(ids.values()),'life roster')
        endpoints=[r for r in stream(folder/'hold.jsonl') if r['kind']=='endpoint']
        check(len(endpoints)==2,'endpoints')
        for ep in endpoints:
            apps={x['uid']:x for x in ep['processes']}
            for uid,life in proof.items():
                for span in life['spans']:
                    app=apps[uid]
                    check(app['cid']==span['cid'] and any(all(o[k]==app[k] for k in ('uid','cid','pid','start_ticks','cgroup'))
                          for o in worker[-1]['applications']),'worker process mismatch')
        check(all(c['attempt']==dir.name and c['namespace']==slot['namespace'] for c in endpoints),'endpoint identity')
    ledger=[]
    for row in freeze['rows']:
        watches=[r for r in events if r['kind']=='pod' and r['obj']['metadata']['uid']==row['uid']]
        states=[(r['mono_ns'],r['obj']) for r in watches]
        def detection(test):
            return min((t for t,o in states if test(o)),default=None)
        ledger.append(dict(session=dir.parent.name,slot=slot['slot'],freeze_ns=freeze['freeze_ns'],**row,
                    watch_assigned_ns=detection(lambda o:o.get('spec',{}).get('nodeName')==A),
                    watch_running_ns=detection(lambda o:o.get('status',{}).get('phase')=='Running'),
                    watch_ready_ns=detection(lambda o:any(c['type']=='Ready' and c['status']=='True'
                                                          for c in o.get('status',{}).get('conditions',[]))),
                    max_restarts=max((c['restartCount'] for t,o in states for c in
                                      o.get('status',{}).get('containerStatuses',[])),default=None)))
    return ledger,load,len(links)


def collect(base,output,corroboration=None):
    profile=assess.session_profile(base)
    env,anchor=environment(base)
    rows=[]
    for path in sorted(base.glob('*/*/slot.json')):raise ValueError('unexpected nested archive')
    for f in sorted(base.glob('*/slot.json')):
        dr=f.parent
        slot=get(f)
        release=get(dr/'release.json')
        result=get(dr/'result.json')
        check(slot['attempt']==result['attempt']==dr.name and result['slot']==slot['slot']
              and result['pilot']==slot['pilot'] and release['verified_absent']
              and release['namespace']==slot['namespace'],'identity or cleanup')
        check(result['status']=='ok','unclassified attempt '+dr.name)
        sha=get(dr/'manifest.json')['sha256']
        with tempfile.TemporaryDirectory() as work:
            folder=Path(work)
            export(dr,folder)
            check(get(folder/'slot.json')==slot,'slot differs')
            computed=assess.inspect_trial(folder)
            check(computed==result['metrics'],'archived result differs '+dr.name)
            if corroboration is not None:
                from corroborate import verify
                readings,snapshots=verify(folder,computed)
                corroboration[0].append(readings)
                corroboration[1].extend(snapshots)
                from policy_history import analyze
                policies=analyze(folder,computed)
                check(sum(r['reports_valid'] for r in policies)==readings['accepted_revisions'] and
                      sum(r['reports_rejected'] for r in policies)==readings['refused_revisions'],'policy evidence reconciliation')
                if not slot['pilot']:corroboration[2].extend(policies)
            item=assess.profiles(folder)
            profile['attempts'].append(item)
            if base.name==FIRST:
                check(slot['pilot'],'formal slot in excluded session')
                rec=result
            else:
                rec=get(base.parent.parent/'checkpoints/verified'/(dr.name+'.json'))
                check(rec['status']=='ok' and rec['pilot']==slot['pilot'] and rec['attempt']==dr.name
                      and rec['slot']==slot['slot'] and rec['metrics']==computed and rec['archive_sha256']==sha,
                      'checkpoint mismatch')
            ledger,load,links=evidence(dr,folder,env,anchor,rec)
            diag=dict(attempt=dr.name,namespace=slot['namespace'],session=base.name,slot=slot['slot'],
                      pilot=slot['pilot'],requested=slot['pods'],eligible=not slot['pilot'],sha256=sha,
                      archive=dr.relative_to(base.parent.parent).as_posix()+'/raw.tar.gz',
                      clocks_during_pilot=load,clocks_during_hold=links,release_utc_s=release['utc'],
                      system_pods=item['api_before']['system_pods'],other_pods=item['api_before']['other_pods'],
                      active=computed['active'],running=computed['running'],ready=computed['ready'],
                      process_uids=computed['processes_observed'])
            rows.append((diag,ledger,rec))
    report=restored_profile(base,profile)
    if base.name!=FIRST:
        index={r['attempt']:r for r in report['attempts']}
        for info,_,rec in rows:
            check(index[rec['attempt']]==rec['profile'],'full CPU replay mismatch')
    write(output/(base.name+'.json'),report)
    return rows

def build(root,dest):
    import figure
    roster=list(plan.plan())
    check(list(csv.DictReader((root/'roster.csv').read_text(encoding='utf-8').splitlines()))==
          [{k:str(v) for k,v in entry.items()} for entry in roster],'plan drift')
    dest.mkdir(parents=True,exist_ok=False)
    profiles=dest/'profiles'
    profiles.mkdir()
    booked=[]
    attempts=[]
    checks=([],[],[])
    for s in sorted((root/'sessions').glob('*')):
        account=reservation(s)
        if booked:check(booked[-1]['released_epoch']<account['opened_epoch'],'overlapping reservations')
        booked.append(account)
        attempts.extend(collect(s,profiles,checks))
    attempts.sort(key=lambda triple:triple[0]['release_utc_s'])
    check(len({x['namespace'] for x,_,_ in attempts})==len(attempts),'namespace reuse')
    check(len({x['attempt'] for x,_,_ in attempts})==len(attempts),'attempt reuse')
    verified={p.stem for p in (root/'checkpoints/verified').glob('*.json')}
    check(verified=={x['attempt'] for x,_,_ in attempts if x['session']!=FIRST},'receipts')
    formal=[r for x,_,r in attempts if x['eligible']]
    check([r['slot'] for r in formal]==[s['slot'] for s in roster],'incomplete or duplicated roster')
    stats.write_csv(dest/'reservations.csv',booked)
    stats.write_csv(dest/'corroboration.csv',checks[0])
    stats.write_csv(dest/'signed_snapshot.csv',checks[1])
    stats.write_csv(dest/'policy_history.csv',checks[2])
    stats.write_csv(dest/'attempts.csv',[row for row,_,_ in attempts])
    stats.write_csv(dest/'timestamps.csv',[r for x,rows,_ in attempts if x['eligible'] for r in rows])
    summary=stats.write_metrics(formal,dest)
    figure.write_figure(dest)
    m=[r['metrics'] for r in formal]
    bursts=[c for v in m for c in v['clocks']]
    holds=[v for v in m if 'e4' in v]
    signed=[a['signed_ns'][1]-a['signed_ns'][0] for v in holds for a in v['audit'] if a['valid']]
    summary.update(e1_ready=sum(v['ready'] for v in m if 'e4' not in v),
                   e1_activated=sum(v['active'] for v in m if 'e4' not in v),
                   e4_running=sum(v['e4']['running'] for v in holds),
                   e4_covered_trial=sum(v['e4']['verified_trial'] for v in holds),
                   e4_covered_window=sum(v['e4']['verified_window'] for v in holds),
                   e4_joint_window=sum(v['e4']['running_and_verified_window'] for v in holds),
                   e4_positive_window=sum(v['e4']['positive_window'] for v in holds),
                   e4_drops_during_holds=sum(v['e4']['node_counter_delta']['dropped'] for v in holds),
                   formal_node_drops=sum(v['node_counters']['dropped'] for v in m),
                   clock_groups=len(bursts),expected_clock_exchanges=24*len(bursts),
                   completed_clock_exchanges=sum(t['observed'] for t in bursts),
                   max_anchor_width_ns=max(t['width_ns'] for t in bursts),
                   max_valid_signing_interval_width_ns=max(signed,default=None))
    summary.update(complete=True,missing_slots=[],excluded_attempts=[x['attempt'] for x,_,_ in attempts if not x['eligible']],
                   reservations=len(booked),estimate_usd=sum(r['estimate_usd'] for r in booked),
                   formal_load_observed=sum(bool(x['clocks_during_pilot']) for x,_,_ in attempts if x['eligible']))
    write(dest/'closure.json',summary)
    if (root/'followup').is_dir():
        from followup_e1 import build as additional
        summary = dict(summary, followup=additional(root, dest))
    return summary

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('dest',type=Path)
    p.add_argument('--root',type=Path,default=BASE)
    args=p.parse_args()
    print(json.dumps(build(args.root,args.dest),sort_keys=True))

