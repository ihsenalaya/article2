"""F4 public replay. Rebuild only from the receipts, retained worker and pilot journals."""
from pathlib import Path
import argparse, csv, json, statistics, tempfile
import f4_plan, f4_record, f4_assemble, f4_compare, f4_metrics, f4_worker_replay, figure_f4
from f4_qualification import IMAGE, AGENT, require
from replay import get, export, digest
import clocks_legacy, replay_private_clocks
ROOT=Path(__file__).resolve().parent
A='runtimeguard-worker-a'
ROLES={A,'runtimeguard-pilot','runtimeguard-control-plane'}
VERIFIER='46d155d7484dbb70e96876431c97eed945d2dc869012285c413528ef804e0566'


def table(path,rows):
    if not rows:
        raise ValueError('empty report '+str(path))
    keys=list(dict.fromkeys(k for r in rows for k in r))
    with path.open('x',encoding='utf8',newline='') as f:
        writer=csv.DictWriter(f, fieldnames=keys, lineterminator='\n')
        writer.writeheader()
        for r in rows:
            writer.writerow({k:json.dumps(v,allow_nan=False,sort_keys=True,separators=(',',':'))
                             if isinstance(v,(dict,list)) else v for k,v in r.items()})


def reservation(s):
    power=f4_record.rows(s/'power.jsonl')
    opened, released=power[0],power[-1]
    lease,=[r for r in power if r.get('reservation')=='F4']
    require(set(lease['roles'])==ROLES and opened['session']==s.name and
            set(opened['initial'].values())=={'VM deallocated'}, 'lease identity')
    require(set(released['confirmed'])==ROLES and set(released['confirmed'].values())=={'PowerState/deallocated'}
            and released['elapsed']<=lease['limit'] and released['totals']['pending'] is None, 'release')
    require(all(x['views']['runtimeguard-worker-b']=='VM deallocated' for x in power if 'views' in x), 'worker B')
    ok=any(r.get('action')=='restore' and r['rc']==0 for r in power)
    if (s/'setup.json').exists():
        data=get(s/'restored.json')
        require(ok and not data.get('failures') and data['mask']==data['configured']==['0-7']*5
                and data['original_template']['original']==data['original_template']['sha256']
                ==get(s/'setup.json')['patch']['original'], 'restoration failure')
    return dict(session=s.name, opened=opened['utc'], released=released['utc'], elapsed_s=released['elapsed'],
                restored=ok, roles=sorted(ROLES), deallocated=len(released['confirmed']), hourly=lease['hourly'],
                estimate_usd=released['elapsed']*float(lease['hourly'])/3600)


def environment(s):
    setup=get(s/'setup.json')
    pre=get(s/'preflight.json')
    require(pre['app']==IMAGE and pre['verifier_sha256']==VERIFIER and setup['agent']['image']==AGENT
            and setup['leader']['image']==get(ROOT/'images.json')['manager'] and
            pre['max_pods']==setup['node']['pods']==110 and setup['node']['cpu']==8 and
            pre['user_masks']==setup['masks']==['0-1']*5 and set(pre['nodes'])=={A,'runtimeguard-control-plane'},
            'enrollment')
    require(set(setup['flags'])=={'--lsm-path=/dev/null','--poll-interval=5s','--evidence-interval=30s',
                                  '--watch-revocation=false','--worker-trust-validation=true'}, 'agent flags')
    probe=get(s/'clocks/admission.json')
    replay=replay_private_clocks.summarize(probe)
    anchor=clocks_legacy.anchor(probe['observations'][0],replay['nodes'][A])
    require(get(s/'clocks/admission-summary.json')==replay and
            get(s/'clocks/admission-anchors.json')[A]==anchor and
            anchor['worker_boot_id']==setup['node']['boot'] and anchor['width_ns']<=50000000, 'probe')
    return setup


def release_record(d):
    if (d/'release.json').exists():
        require(not (d/'recovered.json').exists(),'conflicting release records')
        return get(d/'release.json')
    proof=get(d/'recovered.json')
    source=d.parent.parent
    receipt=source.parent.parent/'receipts'/d.name
    require(get(d/'result.json')['status']=='invalid' and
            get(receipt/'exclusion.json')['classification']=='technical' and
            proof['attempt']==d.name and proof['original_release_unobserved'] is True and
            proof['uid']==get(receipt/'receipt.json')['uid'] and proof['uid'] and
            proof['namespace']==get(d/'slot.json')['namespace'] and proof['verified_absent'] is True,
            'delayed release requires an excluded attempt')
    later=source.parent/proof['session']
    require(later in source.parent.glob('*-solo') and later.name>source.name and
            f4_record.rows(source/'power.jsonl')[-1]['utc']<
            f4_record.rows(later/'power.jsonl')[0]['utc']<proof['utc']<get(later/'calibrated.json')['utc'],
            'delayed release time')
    scans=sorted((later/('recheck-'+d.name)).glob('cleanup-lists-*.json'))
    lists=proof['resources']
    require(scans and get(scans[-1])['resources']==lists and
            set(lists)=={'pods','runtimesecuritypolicies','aiplacementdecisions','runtimeplacementevidences'}
            and all(r['rv'] and r['rv']==r['metadata']['resourceVersion'] and r['matches']==[] and
                    r['path'].endswith('/namespaces/'+('aiops-system' if k=='runtimeplacementevidences'
                                      else proof['namespace'])+'/'+k) for k,r in lists.items()),'recheck')
    return proof

def replay_one(root, d):
    session=d.parent.parent
    setup=environment(session)
    slot=get(d/'slot.json')
    receipt_dir=root/'receipts'/d.name
    result=get(d/'result.json')
    release=release_record(d)
    require(slot['attempt']==d.name==result['attempt'] and slot['namespace']==release['namespace']
            and release['verified_absent'], 'release identity')
    with tempfile.TemporaryDirectory() as work:
        folder=Path(work)/'raw'
        folder.mkdir()
        export(d,folder)
        require(slot==get(folder/'slot.json'),'slot archive mismatch')
        if result['status']!='ok':
            if release.get('original_release_unobserved'):
                require(get(folder/'command.json')['uid']==release['uid'] and
                        get(folder/'cleanup-0.json')['binding_absent'],'original binding check')
            exclusion=get(receipt_dir/'exclusion.json')
            require(exclusion['classification']=='technical' and exclusion['reason']==result['reason'],
                    'technical diagnosis')
            return None
        files,rec,checks=f4_record.normalize(folder,setup,slot)
        require(rec==get(receipt_dir/'receipt.json') and
                all(data==(receipt_dir/f).read_bytes() for f,data in files.items()), 'normalized receipt differs')
        require(checks==get(d/'checks.json'), 'replayed controls differ')
        qualified=f4_record.put(Path(work)/'qualified',files,rec)
        require(qualified==result['qualification'], 'qualification index')
        metrics=f4_metrics.validate(files['stdout.json'],slot['concurrency'],slot['attempts_per_worker'])
        require(metrics==result['metrics'], 'work counts')
        issued=get(d/'issuer.json')
        require(issued['attempt']==d.name and issued['session']==session.name and issued['created']==1
                and issued['accepted']==issued['matched_responses']==issued['verified_decisions']
                ==int(slot['observation']=='ON'), 'issuer confirmation')
        run=get(folder/'invoked.json')
        cleanup=get(folder/get(folder/'cleanup.json')['binding_probe'])
        profile=f4_worker_replay.verify_capture(run,cleanup,slot['observation']=='ON')
        data=json.loads(files['observations.json'])
        start,end=data['invocations'][0]['read_ns']
        mapping=dict(attempt=d.name,slot=slot['slot'],pilot=slot['pilot'],uid=rec['uid'],session=session.name)
        p,q=data['profiles'][0],data['profiles'][-1]
        delta={k:sum(q['counters'][k])-sum(p['counters'][k]) for k in
               ('generated','emitted','dropped','lsm_hook_entered')}
        delta['residual']=delta['generated']-delta['emitted']-delta['dropped']
        diagnostics=dict(**mapping,order=slot['order'],user_cpus=slot['user_cpus'],observation=slot['observation'],
                         concurrency=slot['concurrency'],cgroup=data['cgroup'],cid=data['cid'],boot_id=data['boot_id'],
                         start_ns=start,end_ns=end,invocation_s=(end-start)/1e9,measurement_s=metrics['wall_seconds'],
                         tracked=p['entry'] is not None,decision_uid=p['decision_uid'],**delta,
                         state=data['report_coverage'],reports=data['revisions'],valid=checks['counts']['valid'],
                         positive=checks['counts']['positive'],rejected=checks['counts']['rejected'],
                         during=checks['clocks']['during'],during_full=checks['clocks']['during_full'],
                         **profile)
        # A later report may repeat the same cumulative counters. Retain every
        # revision, but use only the last signed snapshot for the activity table.
        journal=f4_record.rows(folder/'pilot.jsonl')
        # QCPU snapshots accumulate all applied cgroups. The signed field is
        # firstOrZero(info.cgroupIDs), which can differ from the workload leaf.
        applied=[]
        if slot['observation']=='ON':
            lists=[e['policy']['status']['appliedCgroupIDs'] for e in journal if e['kind']=='boundary']
            applied=lists[0]
            require(len(lists)==3 and all(set(t)==set(applied) for t in lists)
                    and str(data['cgroup']) in applied and all(
                        set(map(int,applied)) <= set(s['config']['cgroup_keys']) for s in run['raw']['samples']),
                    'cgroup enrollment')
        diagnostics['applied_cgroups']=applied
        for rev in checks['audit']:
            event=journal[rev['line']-1]
            require(event['kind']=='report' and event['obj']['metadata']['resourceVersion']==rev['rv'],
                    'revision line')
            st=event['obj']['status']
            rev.update(authorization=st.get('authorizationState'),conformance=st.get('conformance'),
                       cgroup=st.get('cgroupID'),behavior=st.get('behavior',{}),
                       drop_count=st.get('dropCount'),since_last=st.get('eventsDroppedSinceLastEvidence'))
            require(str(rev['cgroup']) in applied, 'reported cgroup')
            rev['workload_cgroup']=data['cgroup']
            rev['matches_workload_leaf']=str(rev['cgroup'])==str(data['cgroup'])
        snapshots=[e['obj'] for e in journal if e['kind']=='report_snapshot'
                   and e['obj'].get('status',{}).get('signature',{}).get('signature')]
        require(len(snapshots)<=1, 'multiple evidence objects')
        diagnostics['snapshot_signed']=len(snapshots)
        if snapshots:
            snap,=snapshots
            latest,=[r for r in checks['audit'] if r['rv']==snap['metadata']['resourceVersion']]
            diagnostics.update(final_rv=latest['rv'],final_sequence=latest['sequence'],
                               final_conformance=latest['conformance'],final_authorization=latest['authorization'],
                               final_exec_denied=latest['behavior'].get('execDenied'),
                               final_file_open_denied=latest['behavior'].get('fileOpenDenied'))
        return diagnostics,checks,metrics

def build(root,dest):
    with (root/'roster.csv').open(encoding='utf8') as stream:
        require(list(csv.DictReader(stream))==[{k:str(v) for k,v in r.items()} for r in f4_plan.roster()],
                'reference plan changed')
    sessions=sorted((root/'sessions').glob('*'))
    bookings=[]
    controls=[]
    events=[]
    anchors=[]
    reports=[]
    logs=[]
    for s in sessions:
        cost=reservation(s)
        if bookings:require(bookings[-1]['released']<cost['opened'],'overlapping reservations')
        bookings.append(cost)
        trials=sorted((s/'attempts').glob('*'),key=lambda d:release_record(d)['utc'])
        if any(not get(d/'slot.json')['pilot'] for d in trials):
            cal=get(s/'calibrated.json')
            require(len(cal['attempts'])==4 and set(cal['attempts'])=={d.name for d in trials if get(d/'slot.json')['pilot']}
                    and {(get(d/'slot.json')['user_cpus'],get(d/'slot.json')['observation'])
                         for d in trials if get(d/'slot.json')['pilot']}=={(n,mode) for n in (2,8) for mode in ('ON','OFF')},
                    'missing calibration')
        for d in trials:
            slot=get(d/'slot.json')
            release=release_record(d)
            logs.append(dict(attempt=d.name,slot=slot['slot'],session=s.name,namespace=slot['namespace'],
                         released=release['utc'],absence_checked_in=release.get('session',s.name),
                         delayed=release.get('original_release_unobserved',False),
                         kind=slot['kind'],sha256=get(d/'manifest.json')['sha256'],
                         file=(d/'raw.tar.gz').relative_to(root).as_posix()))
            replay=replay_one(root,d)
            if replay is None:continue
            summary,checks,metrics=replay
            controls.append(summary)
            tag=dict(attempt=d.name,slot=slot['slot'],pilot=slot['pilot'],session=s.name)
            events.extend({**tag,**e} for e in checks['events'])
            anchors.extend({**tag,**e} for e in checks['clocks']['samples'])
            reports.extend({**tag,**e} for e in checks['audit'])
    require(len(logs)==len({r['attempt'] for r in logs})==len({r['namespace'] for r in logs})
            ==len({r['sha256'] for r in logs}), 'duplicate attempt')
    require({v['attempt'] for v in logs}=={f.name for f in (root/'receipts').iterdir() if f.is_dir()},'receipt ledger')
    primary=[r for r in controls if not r['pilot']]
    require([r['slot'] for r in primary]==[r['slot'] for r in f4_plan.roster()], 'order or coverage')
    for prev,nxt in zip(controls,controls[1:]):
        if prev['boot_id']==nxt['boot_id']:
            require(prev['end_ns']<nxt['start_ns'],'overlap')
    f4_assemble.run(root/'receipts',dest)
    for name,rows in [('controls',controls),('events',events),('clocks',anchors),('archives',logs),
                      ('reservations',bookings)]:
        table(dest/(name+'.csv'),rows)
    if reports:table(dest/'reports.csv',reports)
    figure_f4.write_figure(dest/'metrics',dest)
    with (dest/'metrics/trials.csv').open(encoding='utf8') as f:
        data=list(csv.DictReader(f))
    require(all(a['attempt']==b['attempt'] for a,b in zip(primary,data,strict=True)), 'index identity')
    from itertools import product
    cells=[]
    for n,mode,c in product([2,8],['ON','OFF'],[1,2,4,8]):
        group=[r for r in data if (int(r['user_cpus']),r['observation'],int(r['concurrency']))==(n,mode,c)]
        require(len(group)==3,'replicates')
        result=dict(user_cpus=n,tracking=mode,concurrency=c,trials=len(group))
        for k in ('attempts','completed','errors'):
            result[k]=sum(int(r[k]) for r in group)
        for k in ('cpu_us_per_attempt','completed_per_second'):
            v=[float(r[k]) for r in group]
            result[k]=statistics.mean(v)
            result[k+'_sd']=statistics.stdev(v)
        cells.append(result)
    table(dest/'cells.csv',cells)
    # Supplementary sensitivity check after the interruption. The primary
    # estimates in metrics/paired.csv always retain all three blocks.
    by_slot={v['slot']:v for v in primary}
    pairs={(int(v['block']),int(v['user_cpus']),v['observation'],int(v['concurrency'])):v for v in data}
    sensitivity=[]
    for mode,c in product(['ON','OFF'],[1,2,4,8]):
        kept=[]
        for b in [1,2,3]:
            a,q=[pairs[b,n,mode,c] for n in [2,8]]
            if by_slot[a['slot']]['boot_id']==by_slot[q['slot']]['boot_id']:
                kept.append(b)
        require(kept,'no same-boot pairs')
        for metric in ('cpu_us_per_attempt','completed_per_second'):
            deltas={b:float(pairs[b,8,mode,c][metric])-float(pairs[b,2,mode,c][metric]) for b in [1,2,3]}
            sensitivity.append(dict(contrast='8 minus 2',tracking=mode,concurrency=c,metric=metric,
                                    all_blocks=statistics.mean(deltas.values()),same_boot_blocks=kept,
                                    same_boot_mean=statistics.mean(deltas[b] for b in kept)))
    table(dest/'sensitivity.csv',sensitivity)
    closing=dict(complete=True,missing=[],trials=len(primary),cells=len(cells),raw=len(logs),
                 pilots=sum(r['kind']=='pilot' for r in logs),technical_exclusions=len(logs)-len(controls),
                 attempts=sum(r['attempts'] for r in cells),completed=sum(r['completed'] for r in cells),
                 errors=sum(r['errors'] for r in cells),clock_observations=sum(r['observed'] for r in anchors if not r['pilot']),
                 widest_anchor_ns=max(r['width_ns'] for r in anchors if not r['pilot']),
                 during=sum(r['during'] for r in primary),min_during=min(r['during'] for r in primary),
                 reports=sum(r['reports'] for r in primary),positive_reports=sum(r['positive'] for r in primary),
                 valid_reports=sum(r['valid'] for r in primary), rejected_reports=sum(r['rejected'] for r in primary),
                 observed_absence=sum(r['state']=='observed_absence' for r in primary),
                 node_drops=sum(r['dropped'] for r in primary),estimate_usd=sum(b['estimate_usd'] for b in bookings))
    require(closing['attempts']==270000 and closing['errors']+closing['completed']==270000,'work coverage')
    (dest/'closure.json').write_bytes(json.dumps(closing,allow_nan=False,indent=2,sort_keys=True).encode()+b'\n')
    return closing

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dest',type=Path)
    parser.add_argument('--root',type=Path,default=ROOT)
    args=parser.parse_args()
    print(json.dumps(build(args.root,args.dest),sort_keys=True))
