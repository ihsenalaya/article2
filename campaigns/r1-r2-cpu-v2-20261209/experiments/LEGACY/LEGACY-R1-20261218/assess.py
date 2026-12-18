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
        trial=closed['window_ns']
        # The certified observation period for the new namespace starts with
        # an empty ledger. No UID existed before the pilot opened the watches.
        timestamps=[r for r in worker+hold if 'utc_ns' in r and 'mono_ns' in r]
        offsets=[r['utc_ns']-r['mono_ns'] for r in timestamps]
        check(max(offsets)-min(offsets)<50_000_000,'worker wall step')
        check(ready['window_ns'][0]==trial[0] and h['window_ns'][1]<=trial[1],'hold nesting')
        def project(issued_s,received_ns,uid):
            # Authoring time is encoded as a whole UTC second. Bound signing
            # by the earliest possible authoring time and the pilot receipt.
            lo=max(trial[0],issued_s*N-max(offsets)-50_000_000)
            hi=min(trial[1]-1,received_ns+max(t['upper_ns'] for t in clock)+50_000_000)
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
    return d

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
