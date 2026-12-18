"""Additional public checks on raw process identities, node counters and final report lists."""
from collections import defaultdict, Counter
import json
from pathlib import Path
import worker, legacy_verify as evidence, assess
from replay import get, check

def readings(raw):
    record=raw['data'] if 'data' in raw else raw
    sums,groups=worker.decode(record['raw'])
    check(all(record[k]==v for k,v in sums.items()),'decoded BPF totals')
    check(json.loads(json.dumps(groups))==record['per_cpu'],'per-CPU BPF totals')
    return sums

def verify(folder,metrics):
    slot=get(folder/'slot.json')
    events=list(assess.stream(folder/'pilot.jsonl'))
    journal=list(assess.stream(folder/'worker.jsonl'))
    inv=[x for x in journal if x['kind']=='inventory']
    clocks=[x['sample'] for x in journal if x['kind']=='profile']
    uids={r['uid'] for r in metrics['details'] if r['uid']}
    check(all(not x['uid'] or x['uid'] in uids for x in journal[-1]['applications']),'worker UID binding')
    pre,post=[readings(x) for x in journal if x['kind']=='counters']
    check(pre['lsm_hook_entered']==post['lsm_hook_entered']==0,'audit mode counter')
    live=defaultdict(set)
    by_uid=defaultdict(set)
    for r in events:
        if r['kind']!='pod':continue
        obj=r['obj']
        uid=obj['metadata']['uid']
        check(uid in uids,'Pod watch scope')
        for c in obj.get('status',{}).get('containerStatuses',[]):
            if c['name']=='workload' and c.get('containerID'):
                live[uid].add(c['containerID'].removeprefix('containerd://'))
    for snap in inv:
        for record in snap['containers']:
            by_uid[record['uid']].add(record['cid'])
    summary=dict(attempt=slot['attempt'],slot=slot['slot'],pilot=slot['pilot'],requested=slot['pods'],
                 created=len(uids),poll_running=metrics['running'],pod_watch_uid_with_cid=len(live),
                 cri_enumerated=len(by_uid),process_uid=metrics['processes_observed'],
                 scans=len(clocks),user_thread_reads=sum(len(v['tasks']) for v in clocks),
                 max_scan_ns=max(v['read_ns'][1]-v['read_ns'][0] for v in clocks),
                 counters_verified=2)
    if slot['series']=='E1':
        appraisal=evidence.verify(folder,boot_id=journal[-1]['boot_id'],project=None,include_e1=True)['counts']
    else:
        appraisal=metrics['appraisals']
    summary.update(revisions=appraisal['signed'],authentic_revisions=appraisal['signature_verified'],
                   accepted_revisions=appraisal['valid'],refused_revisions=appraisal['rejected'],
                   refused_without_binding=appraisal.get('unbound_revisions',0))
    if slot['series']=='E4':
        hold=list(assess.stream(folder/'hold.jsonl'))
        h=hold[-1]
        for x in (h['before'],h['after']):
            check(readings(x)['lsm_hook_entered']==0,'LSM while auditing')
        summary['counters_verified']=4
        for row in h['lifecycles']:
            uid=row['uid']
            ids={r['cid'] for r in row['spans']}
            check(live[uid]==by_uid[uid]==ids,'E4 identities differ')
        for snap in inv:
            if snap['read_ns'][0]>=h['window_ns'][0] and snap['read_ns'][1]<=h['window_ns'][1]:
                check({p['uid'] for p in snap['processes']}==uids,'E4 intermediate inventory')
        summary['interior_inventories']=sum(h['window_ns'][0]<=s['read_ns'][0]<=s['read_ns'][1]<=h['window_ns'][1] for s in inv)
    samples=[]
    for r in events:
        if r['kind']!='report_snapshot':continue
        obj=r['obj']
        status=obj.get('status',{})
        if not status.get('signature',{}).get('signature'):continue
        payload,facts=evidence.signature(obj,evidence.PINS[assess.A])
        values=status.get('behavior',{})
        known={k:v for k,v in values.items() if k in evidence.BEHAVIOR}
        samples.append(dict(slot=slot['slot'],attempt=slot['attempt'],pilot=slot['pilot'],
                      uid=status.get('podUID'),name=obj['metadata']['name'],rv=obj['metadata']['resourceVersion'],
                      conformance=status.get('conformance'),authorization=status.get('authorizationState'),
                      sequence=status.get('evidenceSequence'),payload_digest=facts['payload_digest'],
                      signature_verified=facts['ed25519'] and facts['digest_match'],
                      observed_behavior=known,fields_present=len(known),
                      recorded_events=sum(known.values()),drop_count=status.get('dropCount'),
                      events_dropped_since_last_evidence=status.get('eventsDroppedSinceLastEvidence')))
    final,=[e for e in events if e['kind']=='snapshot']
    check(final['signed']==len(samples),'signed snapshot count')
    summary.update(signed_snapshot=len(samples),signed_distinct=len({s['uid'] for s in samples}),
                   authenticated=sum(s['signature_verified'] for s in samples),
                   violation_snapshot=sum(s['conformance']=='violation' for s in samples),
                   nonzero_behavior=sum(s['recorded_events']>0 for s in samples),
                   recorded_events=sum(s['recorded_events'] for s in samples),
                   explicit_drop_count=sum(s['drop_count'] is not None for s in samples),
                   explicit_since_last=sum(s['events_dropped_since_last_evidence'] is not None for s in samples))
    return summary,samples
