"""Deterministic assessment of one closed LEGACY attempt from recorded evidence."""
from pathlib import Path
import json,tempfile
import e1_check,legacy_verify,overlap,profile_check,plan,replay_private_clocks
from replay import get,check,export,digest
from clocks_legacy import anchor
A='runtimeguard-worker-a'
N=10**9

def stream(path):
    with path.open('rb') as f:
        for line in f:yield json.loads(line)

def profiles(folder):
    run={}
    samples=[]
    for r in stream(folder/'worker.jsonl'):
        if r['kind']=='closed':run=r
        elif r['kind']=='profile':samples.append(r['sample'])
    return dict(**run,samples=samples,api_before=get(folder/'api-before.json'),api_after=get(folder/'api-after.json'))

def session_profile(root):
    return dict(node=A,session=root.name,boot_id=get(root/'setup.json')['node']['boot'],
                vm_size='Standard_D8s_v7',baseline=get(root/'baseline.json'),attempts=[])

def timing(folder,boot,worker):
    rows=[]
    for p in (folder/'clocks').glob('*-summary.json'):
        label=p.name[:-len('-summary.json')]
        source=get(p.with_name(label+'.json'))
        check(source['label']==label and source['reference']=='runtimeguard-pilot','probe source')
        report=replay_private_clocks.summarize(source)
        check(report==get(p),'clock replay')
        obs,=source['observations']
        info=anchor(obs,report['nodes'][A])
        check(info==get(p.with_name(label+'-anchors.json'))[A] and info['worker_boot_id']==boot
              and info['pilot_boot_id']==worker and info['width_ns']<=50_000_000,'invalid anchor')
        rows.append(dict(label=label,observed=sum('t4' in x for x in obs['samples']),**info))
    rows.sort(key=lambda r:r['pilot_mono_ns'])
    check(len(rows)>=3 and rows[0]['label']=='before' and rows[-1]['label']=='after','missing clock phase')
    return rows

def inspect_trial(folder):
    slot=get(folder/'slot.json')
    events=list(stream(folder/'pilot.jsonl'))
    worker=list(stream(folder/'worker.jsonl'))
    d=e1_check.audit(folder)
    ready,=[r for r in worker if r['kind']=='ready']
    closed=worker[-1]
    check(closed['kind']=='closed' and closed['process_ledger_complete'],'missing worker records')
    before,after=[r['data'] for r in worker if r['kind']=='counters']
    check(before['map_id']==after['map_id'] and before['lsm_hook_entered']==after['lsm_hook_entered']==0,'audit counter')
    check(ready['agent']==closed['agent'] and closed['attempt']==slot['attempt'],'agent or attempt drift')
    boot=ready['boot_id']
    pilot,=[r for r in events if r['kind']=='pilot']
    clock=timing(folder,boot,pilot['boot'])
    observed={r['uid'] for r in closed['applications']}
    running={r['uid'] for r in d['details'] if r['running_ms'] is not None}
    check(running<=observed,'running workload absent from process journal')
    d['processes_observed']=len(observed)
    d['clocks']=clock
    d['node_counters']=overlap.counter_deltas(dict(before=before,after=after,attempt=slot['attempt'],node=A,boot_id=boot),closed['window_ns'])
    if slot['series']=='E4':
        hold=list(stream(folder/'hold.jsonl'))
        h=hold[-1]
        check(h['kind']=='held' and h['boot_id']==boot,'worker identity')
        outer=closed['window_ns']
        origin,=[r for r in events if r['kind']=='origin']
        freeze,=[r for r in events if r['kind']=='freeze']
        follow,=[r for r in events if r['kind']=='followup']
        snapshot,=[r for r in events if r['kind']=='snapshot']
        done,=[r for r in events if r['kind']=='closed']
        created={r['uid']:r['begin_ns'] for r in events if r['kind']=='created'}
        first=next(r for r in worker if r['kind']=='inventory')
        check(not first['containers'] and not first['processes'] and len(created)==slot['pods']
              and origin['mono_ns']<=min(created.values())<=max(created.values())<=freeze['freeze_ns']
              and freeze['freeze_ns']==follow['freeze_ns']<=follow['mono_ns']<=snapshot['received_ns']
              <=done['mono_ns'],'report capture order')
        check(all(r['boot_id']==boot and r['attempt']==slot['attempt'] for r in [ready,closed,h,first])
              and ready['window_ns'][0]==outer[0]<=first['mono_ns']<=ready['mono_ns']<h['planned_ns']
              <h['window_ns'][1]<=h['mono_ns']<outer[1],'hold nesting')
        # Report observation closes at the pilot listing or the last watch
        # delivery. Preserve the uncertainty of that endpoint. The worker's
        # later shutdown bounds it by causality, it is not the watch close.
        end=max([snapshot['received_ns']]+[r['mono_ns'] for r in events if r['kind']=='report'])
        check(end<=done['mono_ns'],'report after closure')
        guard=50_000_000
        lo_offset=min(t['lower_ns'] for t in clock)-guard
        hi_offset=max(t['upper_ns'] for t in clock)+guard
        offsets=[]
        for r in [ready,h,closed]+[r for r in hold if r['kind']=='planned']:
            offsets.extend(r['utc_ns']-t for t in r['read_ns'])
        packets=[]
        for t in clock:
            obs=get(folder/'clocks'/(t['label']+'.json'))['observations'][0]
            pair=obs['worker']['clock']
            offsets.extend(pair['realtime_ns']-pair[k] for k in ('monotonic_ns','end_ns'))
            packets.extend(tuple(x[k]['monotonic_ns'] for k in ('t1','t2','t3','t4'))
                           for x in obs['samples'] if 't4' in x)
        check(max(offsets)-min(offsets)<guard,'worker wall step')
        def limits(x):
            low=max([x+lo_offset]+[c for a,b,c,z in packets if z<x])
            high=min([x+hi_offset]+[b for a,b,c,z in packets if a>x])
            check(low<=high,'inconsistent causal order')
            return low,high
        end_lo,end_hi=limits(end)
        end_range=[max(h['mono_ns'],end_lo),min(outer[1]-1,end_hi)]
        check(end_range[0]<=end_range[1],'watch close bracket')
        trial=[outer[0],end_range[1]+1]
        f_lo,f_hi=limits(freeze['freeze_ns'])
        left=h['window_ns'][0]
        d['watch']=dict(empty_prefix_ns=[outer[0],ready['mono_ns']],origin_pilot_ns=origin['mono_ns'],
                        snapshot_pilot_ns=snapshot['received_ns'],end_pilot_ns=end,end_worker_ns=end_range,
                        worker_hold_return_ns=h['mono_ns'],guard_ns=guard,worker_utc_offset_ns=[min(offsets),max(offsets)],
                        freeze_to_window_ns=[max(0,left-f_hi),left-f_lo],offset_ns=[lo_offset,hi_offset])
        d['lifecycles']=h['lifecycles']
        def project(issued_s,received_ns,uid):
            # Authoring time is encoded as a whole UTC second. Bound signing
            # by the earliest possible authoring time and the pilot receipt.
            lo=max(ready['mono_ns'],limits(created[uid])[0],issued_s*N-max(offsets)-guard)
            hi=min(trial[1]-1,limits(received_ns)[1])
            if received_ns<=freeze['freeze_ns']:hi=min(hi,h['planned_ns'])
            return lo,hi
        proof=legacy_verify.verify(folder,boot_id=boot,project=project)
        check(all(r['mode']=='simulated' for r in proof['audit']),'unexpected evidence mode')
        uids=[r['uid'] for r in d['details']]
        data=dict(schema='legacy-e4-v1',clock='CLOCK_MONOTONIC',attempt=slot['attempt'],node=A,boot_id=boot,
                  trial_ns=trial,window_ns=h['window_ns'],planned_ns=h['planned_ns'],uids=uids,
                  watch_complete=True,watch_ns=trial,lifecycles=h['lifecycles'],before=h['before'],after=h['after'],
                  evidence=proof['evidence'],reports=proof['reports'])
        d['e4']=overlap._analyze(data,len(uids)) if slot['pilot'] else overlap.analyze(data)
        d['audit']=proof['audit']
        d['appraisals']=proof['counts']
    # Store tuples of bounds as JSON arrays on acquisition and on replay.
    return json.loads(json.dumps(d,allow_nan=False))

def receipt(directory,private,dest):
    import replay_decisions
    s=get(directory/'slot.json')
    t=get(directory/'result.json')
    check(get(directory/'release.json')['verified_absent'],'missing release')
    with tempfile.TemporaryDirectory() as work:
        folder=Path(work)
        export(directory,folder)
        check(get(folder/'slot.json')==s and t['metrics']==inspect_trial(folder),'replay mismatch')
        profile=session_profile(directory.parent)
        item=profiles(folder)
        profile['attempts']=[item]
        prof=profile_check.validate(profile,acquisition=True)['attempts'][0]
    signed=replay_decisions.inspect(directory,private)
    rec=dict(slot=s['slot'],attempt=s['attempt'],status='ok',pilot=s['pilot'],metrics=t['metrics'],
             profile=prof,issuer=signed,archive_sha256=get(directory/'manifest.json')['sha256'])
    dest.mkdir(exist_ok=True,parents=True)
    file=dest/(directory.name+'.json')
    tmp=file.with_suffix('.partial')
    tmp.write_bytes(json.dumps(rec,sort_keys=True,allow_nan=False).encode()+b'\n')
    tmp.replace(file)

def complete(pub):
    done=set()
    for path in (pub/'checkpoints/verified').glob('slot-*.json'):
        result=get(path)
        check(not result['pilot'] and result['slot'] not in done and result['status']=='ok','double counting')
        done.add(result['slot'])
    return done
