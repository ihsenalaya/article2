"""Reconcile attempted slots, independent clocks, post-delete checks and Azure estimates."""
from audit import *
from collections import Counter
import bisect
def main(out):
    data=root/'records'
    ev=rows(root/'ledger.jsonl')
    trials=list(csv.DictReader((root/'analysis/trials.csv').open()))
    assert [r['slot'] for r in trials]==[e['slot'] for e in ev if e['event']=='reserved']==sorted(d.name for d in data.iterdir())
    assert len(trials)==63
    assert [e['slot'] for e in ev if e['event']=='hold']==['S-054','S-063']
    assert [e['slot'] for e in ev if e['event']=='verified']==[r['slot'] for r in trials[:-1]]
    assert list(csv.DictReader((root/'analysis/formal.csv').open()))==[{k:v for k,v in t.items() if k not in ('sc09','creation_to_exec_ns','classification')} for t in trials[:-1]]
    issues=[r for r in read(root/'analysis/issuer-check.json') if r['group']=='records']
    assert len(issues)==len(trials)
    clocks=[]
    for t,issuer in zip(trials,issues):
        slot=t['slot']
        d=data/slot
        assert issuer['verified'] and issuer['uid']==t['uid'] and issuer['slot']==slot
        assert issuer['payload_sha256']==read(d/'issuer.json')['payload_sha256']
        expected=read(root/'leaf.json')['digest'] if t['version']!='revision' else read(root/'images.json')['revision-agent']
        assert read(d/'agent-before.json')['image']==expected
        a=root/'analysis'/slot
        stages={r['stage']:int(r['worker_ns']) for r in csv.DictReader((a/'timeline.csv').open())}
        anchors=rows(d/'anchors.jsonl')
        phases=Counter()
        for x in anchors:
            if x['status']!='observed':continue
            ns=x['t2']['monotonic_ns']
            phases['before' if ns<stages['created'] else 'during' if ns<=stages['maps_end'] else 'after']+=1
        assert all(phases[p] for p in ['before','during','after'])
        c=read(a/'clock.json')
        assert c['observed_exchanges']==sum(phases.values())
        clocks.append(dict(slot=slot,**phases,total=len(anchors),failed=len(anchors)-sum(phases.values()),
            local_client_ns=c['max_observed_client_clock_interval_difference_ns'],
            local_responder_ns=c['max_observed_responder_clock_interval_difference_ns']))
    with (out/'anchors.csv').open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=clocks[0],lineterminator='\n');w.writeheader();w.writerows(clocks)
    d=data/'S-063'
    final=read(d/'final-state.json')
    assert all(final[x+'_absent'] for x in ('namespace','policy','pod_cgroup'))
    assert final['identity']==read(d/'agent-before.json')
    snapshots=[read(d/'after.json'),read(d/'late-read.json'),final['maps']]
    counts=[]
    for s in snapshots:
        assert s['boot']==trials[-1]['boot'] and s['maps']==snapshots[0]['maps']
        ids=[[r['formatted']['key']['cgroup_id'] for r in s['data'][k]] for k in ('file_rules','net_rules','exec_rules')]
        assert ids==[[48218],[48218]*9,[]]
        counts.append(dict(worker_start=s['start'],worker_end=s['end'],delta_s=(s['start']-snapshots[0]['start'])/1e9,file=1,network=9,exec=0))
    log=(d/'post-clean.log').read_text()
    assert any('leaf=48218' in line and 'ok=true' in line for line in log.splitlines())
    assert 'object has been modified' in log and 'cgroupIDs=[48297]' in log
    assert any('id=48218 level=3' in l and trials[-1]['uid'].replace('-','_') in l for l in read(d/'trace-end.json')['trace'])
    save(out/'sc09.json',dict(slot='S-063',parent=48218,observations=counts,formal_eligible=False))
    cost=[]
    for stage,path in [('first',root.parent/'S00-R1-20261216'),('second',root)]:
        starts={l.split()[-1]:datetime.fromisoformat(l.split()[0]) for l in (root/(stage+'-start.log')).read_text().splitlines() if ' starting ' in l}
        for item in read(path/'power.json'):
            assert item['state']==['PowerState/deallocated']
            vm=item['vm']
            elapsed=(datetime.fromisoformat(item['utc'])-starts[vm]).total_seconds()
            sku='Standard_D8s_v7' if vm.endswith('worker-a') else 'Standard_D4s_v7'
            rate=read(root/'prices.json')[sku]['price']['unitPrice']
            cost.append(dict(session=stage,vm=vm,seconds=elapsed,sku=sku,usd_per_hour=rate,usd=rate*elapsed/3600))
    assert len(cost)==6
    save(out/'cost.json',dict(estimate_usd=round(sum(r['usd'] for r in cost),4),compute_only=cost))
if __name__=='__main__':main(Path(sys.argv[1]))
