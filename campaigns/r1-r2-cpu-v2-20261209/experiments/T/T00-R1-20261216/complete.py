"""Supplementary custody audit. Leave frozen classifications unchanged."""
from analyze import *
from oracle import valid
out=Path(sys.argv[1])
tool=Path(sys.argv[2]).resolve()
trials=list(csv.DictReader((out/'trials.csv').open()))
controls=list(csv.DictReader((out/'controls.csv').open()))
pins=load(here/'pins.json')
env=load(here/'enrolled.json')
images=load(here/'images.json')
assert all(env['containers'][k]==images[k] for k in ('agent','manager'))
assert all(env[k]['image']==images['agent'] and env[k]['restarts']==0 for k in ('agent','signer'))
receipts={r['slot']:r for r in csv.DictReader((here/'decision-checks.csv').open())}
assert len(receipts)==33 and all(len({r[k] for r in receipts.values()})==33 for k in ('token_sha256','archive_sha256','decision_hash'))
assert len(trials)==30 and len(controls)==60 and len(lines(here/'ledger.jsonl'))==60
assert {p.name for p in (here/'records').iterdir()}=={r['slot'] for r in trials}
assert not any(r['event']=='hold' for r in lines(here/'ledger.jsonl'))
assert all(sha(frozen/'checks'/f'{k}.manifest')==images[k].split('sha256:')[1] for k in ('agent','manager'))
inventory=[]
checks=[]
reports=[]
annotations=[]
monitors=set()
for group in ('calibration','records'):
    for d in sorted((here/group).iterdir()):
        tag=d.name
        r=receipts[tag]
        g=lambda k:load(d/(k+'.json'))
        slot=g('slot')
        uid=g('pod-before')['uid']
        issuer=g('issuer')
        assert r['Ed25519']=='verified' and r['decision_hash']==g('P-before')['spec']['derivation']['decisionHash']
        assert all(r[k]==issuer[k] for k in ('token_sha256','archive_sha256'))
        assert issuer['signer_sha256']==fingerprint(load(here/'scheduler.json')['public_hex'])
        assert issuer['verified'] and issuer['uid']==uid
        expected={k+'-'+phase+'.json' for phase in ('before','after') for k in ('D','P','T','pod','maps','control')}
        expected.update('agent.log anchors.jsonl api.jsonl client.jsonl complete.json end.json evidence.jsonl issuer.json mutation.json policy.jsonl public.hex receiver.jsonl setup.json slot.json verdicts.jsonl'.split())
        if slot['case']=='counter':
            expected.update(['patch.json','response.json'])
            if g('response')['rc']==0:expected.add('retrieved.json')
        if not g('mutation')['presented']:expected.remove('T-after.json')
        stored={line.split('  ',1)[1] for line in (d/'SHA256SUMS').read_text().splitlines()}
        assert not expected-stored and stored=={p.name for p in d.iterdir() if p.name!='SHA256SUMS'}
        for phase in ('before','after'):
            snap=load(here/'between'/f'{tag}-{phase}.json')['snapshot']
            assert all(snap[k]==env['maps'][k] for k in ('maps','hooks','boot'))
            assert all([int(v,0) for v in x['value']]==[1,0,0,0,0,0,1,0] for x in snap['data']['all_configs'])
        for rec in lines(d/'verdicts.jsonl'):
            for c in rec['verdict']['checks']:
                checks.append(dict(slot=tag,phase=rec['label'],check=c['name'],passed=c['passed'],diagnostic=c['message']))
        aug=slot['case']=='counter' and g('mutation')['presented']
        patchrv=g('T-after')['metadata']['resourceVersion'] if aug else None
        if aug:
            assert g('patch')==[dict(op='test',path='/metadata/resourceVersion',value=g('T-before')['metadata']['resourceVersion']),
                dict(op='replace',path='/status/behavior/connectAllowed',value=g('T-before')['status']['behavior']['connectAllowed']+1)]
        seq=0
        digest=''
        changed=0
        for line in lines(d/'evidence.jsonl'):
            obj=line.get('object',{})
            status=obj.get('status',{})
            if not status.get('signature',{}).get('signature'):continue
            rv=obj['metadata']['resourceVersion']
            monitors.add(status['monitorEpoch'])
            assert uid==status['podUID']
            # A startup status can omit the authorization sync. The typed
            # Go object uses zero time for that field. No observed time is imputed.
            missing_sync=not status.get('lastAuthorizationSync')
            if missing_sync:
                assert status['authorizationState']=='unknown'
                typed=copy.deepcopy(obj)
                typed['status']['lastAuthorizationSync']='0001-01-01T00:00:00Z'
                authentic=valid(typed,pins[A])
            else:authentic=valid(obj,pins[A])
            matching=[v['object'] for v in lines(d/'policy.jsonl') if 'object' in v and v['object']['metadata']['generation']==status['policyGeneration']]
            assert matching
            now=int(datetime.datetime.fromisoformat(line['received_utc'][:19]+'+00:00').timestamp())
            with tempfile.TemporaryDirectory() as work:
                verdict,_,_=verify(tool,pins[A],Path(work),obj,matching[0],now)
                assert next(c['passed'] for c in verdict['checks'] if c['name']=='signature')==authentic
                reasons='|'.join(c['name'] for c in verdict['checks'] if not c['passed']) or 'none'

            if rv==patchrv:
                assert not authentic and status==g('T-after')['status']
                changed+=1
            else:
                assert authentic and status['evidenceSequence']==seq+1 and status.get('previousEvidenceDigest','')==digest
                digest=status['signature']['payloadDigest']
                seq+=1
            reports.append(dict(slot=tag,rv=rv,seq=status['evidenceSequence'],source='API patch' if rv==patchrv else 'agent',authentic=authentic,
                state=status['authorizationState'],generation=status['policyGeneration'],missing_sync=missing_sync,watch_checks_failed=reasons,drop_count=status.get('dropCount',0),received=line['received_utc']))
        assert changed==int(aug)
        last=here/'between'/f'{tag}-last.json'
        final='absent'
        if last.exists():
            obj=load(last)
            assert obj['status']['podUID']==uid
            final='verified' if valid(obj,pins[A]) else 'unverified'
        for line in (d/'agent.log').read_text().splitlines():
            if 'level=ERROR' in line or 'msg="cgroup invalidation"' in line:
                annotations.append(dict(slot=tag,event=line))
        inventory.append(dict(group=group,slot=tag,files=len(stored),missing=len(expected-stored),decisions=r['Ed25519'],
            original_reports=seq,api_counter_changes=changed,teardown=final,appraisals=len(lines(d/'verdicts.jsonl'))))
assert len(monitors)==1
for title,rows in [('coverage',inventory),('checks',checks),('watch',reports)]:table(out/(title+'.csv'),rows)
(out/'annotations.json').write_text(json.dumps(annotations,indent=2)+'\n')
print('Inventory',len(inventory),'checks',len(checks),'watch rows',len(reports),'annotations',len(annotations))
