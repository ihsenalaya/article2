"""Reconstruct fixture digests independently and cross-check custody and controls."""
import argparse,csv,hashlib,json,math,statistics,sys,tempfile
from pathlib import Path
from analyze import here,load,lines,sha,table,verify,frozen

def digest(value,canonical=True):
    return hashlib.sha256(json.dumps(value,sort_keys=canonical,separators=(',',':')).encode()).hexdigest()

def hashes(d):
    # The fixture contains ASCII strings, integers, lists and objects only.
    # Preserve Go declaration order for the raw payload, sort for canonical hashes.
    p=load(d/'P-before.json')['spec']
    b=p['binding']
    issued=int(b['decisionNonce'])//10**9
    payload=dict(decision_id=b['decisionID'],decision_version=b['decisionVersion'],
        decision_epoch=b['decisionEpoch'],decision_nonce=b['decisionNonce'],
        pod_uid=b['podUID'],pod_spec_hash=b['podSpecHash'],image_digest=b['imageDigest'],
        model_digest=b['modelDigest'],node_identity=b['nodeIdentity'],runtime_class=b['runtimeClass'],
        evidence_hash='test-evidence-hash',policy_hash='test-policy-hash',issued_at=issued,expires_at=issued+360,
        exec_policy_request=dict(enforcement_mode='enforce',default_action='deny',allowed_exec_paths=['/bin/sleep']),
        file_policy_request=dict(default_action='deny',allowed_file_paths=['/etc/hosts']),
        network_policy_request=dict(default_action='deny',allowed_cidrs=['10.44.1.30/32'],allowed_ports=[load(d/'setup.json')['port']]))
    issuer=load(d/'issuer.json')
    # Nonce and issuance are two consecutive calls to the issuer clock.
    if digest(payload,False)!=issuer['payload_sha256']:
        payload['issued_at']+=1
        payload['expires_at']+=1
    assert digest(payload,False)==issuer['payload_sha256'],d
    decision=digest(payload)
    policy=digest({k:v for k,v in p.items() if k!='derivation'})
    assert decision==p['derivation']['decisionHash'] and policy==p['derivation']['policyHash']
    for label in ('before','after'):
        report=load(d/('T-'+label+'.json'))['status']
        assert report['decisionHash']==decision and report['policyHash']==policy
    return decision,policy

def read_csv(path):
    with path.open() as stream:return list(csv.DictReader(stream))

def boundaries(tag,env):
    result=[]
    for phase in ('before','after'):
        meta=load(here/'between'/f'{tag}-{phase}.json')
        snap=meta['snapshot']
        assert meta['agent']==env['agent'] and meta['agent']['restarts']==0
        assert meta['agent']['ready'] and meta['idle'] and meta['ntp']=={'pilot':'yes','worker':'yes'}
        assert all(snap[k]==env['maps'][k] for k in ('maps','hooks','boot'))
        entries=snap['data']['all_configs']
        keys=set()
        for row in entries:
            assert [int(v,0) for v in row['value']]==[1,0,0,0,0,0,1,0],(tag,phase)
            keys.add(int.from_bytes(bytes(int(b,0) for b in row['key']),'little'))
        counts=[len(snap['data'][k]) for k in ('exec_rules','file_rules','net_rules')]
        assert not any(counts) and len(keys)==len(entries)
        result.append(dict(slot=tag,phase=phase,utc_ns=meta['utc_ns'],worker_start_ns=snap['start'],
            worker_end_ns=snap['end'],agent_uid=meta['agent']['uid'],restarts=meta['agent']['restarts'],
            exec_rules=counts[0],file_rules=counts[1],net_rules=counts[2],deny_only=len(entries)))
    return result,keys

def audit_set(tool,analysis,out):
    out.mkdir(exist_ok=True)
    env=load(here/'enrolled.json')
    roster=read_csv(frozen/'slots.csv')
    trials=read_csv(analysis/'trials.csv')
    reports=read_csv(analysis/'reports.csv')
    events=read_csv(analysis/'events.csv')
    summary=load(analysis/'summary.json')
    assert summary['sealed']==len(trials)<=40 and len(events)==summary['events']
    assert [r['slot'] for r in trials]==[r['slot'] for r in roster[:len(trials)]]
    assert len({r['uid'] for r in trials})==len(trials)
    controls=[];proof=[];problems=[]
    for tag in ('check-01','check-02'):
        pair,_=boundaries(tag,env)
        controls.extend(pair)
    with tempfile.TemporaryDirectory() as work:
        for i,row in enumerate(trials):
            tag=row['slot']
            d=here/'records'/tag
            decision,policy=hashes(d)
            pair,denied=boundaries(tag,env)
            controls.extend(pair)
            before,after=[load(d/f'maps-{phase}.json') for phase in ('before','after')]
            assert pair[0]['worker_end_ns']<before['start']<after['end']<pair[1]['worker_start_ns']
            ids=set(int(k) for k in before['data']['configs'])
            assert ids<=denied
            assert row['case']==roster[i]['case'] and row['field']==roster[i]['changed_field']
            setup=load(d/'setup.json')
            name=setup['name']
            assert setup['case']==row['case'] and setup['field']==row['field']
            assert all(not x['rc'] for x in lines(d/'api.jsonl'))
            witnesses=[x['marker'] for x in lines(d/'receiver.jsonl')]
            assert all(m.startswith(name+'-') for m in witnesses)
            assert witnesses.count(name+'-after')==int(row['received'])
            v=lines(d/'verdicts.jsonl')
            for label,record in zip(('before','after'),v,strict=True):
                obj=load(d/f'T-{label}.json')
                p=load(d/f'P-{label}.json')
                expected,rc,err=verify(tool,(d/'public.hex').read_text().strip(),Path(work),obj,p,record['now']//10**9)
                assert rc==record['rc'] and expected==json.loads(record['stdout']) and err==record['stderr']
            stream=[r for r in reports if r['slot']==tag]
            assert len(stream)==int(row['signed']) and all(r['signature']=='True' for r in stream)
            last=here/'between'/f'{tag}-last.json'
            seq=None;verified=None
            if last.exists():
                t=load(last)
                assert t['status']['podUID']==row['uid']
                seq=t['status']['evidenceSequence']
                verdict,_,_=verify(tool,(d/'public.hex').read_text().strip(),Path(work),t,load(d/'P-after.json'),pair[1]['utc_ns']//10**9)
                verified=next(c['passed'] for c in verdict['checks'] if c['name']=='signature')
                assert verified and seq>=len(stream)
            for event in (x for x in events if x['slot']==tag):
                if event['usable_50ms']!='True':
                    problems.append(dict(slot=tag,category='clock',detail=event['event'],width_ns=event['width_ns']))
            for log in (d/'agent.log').read_text().splitlines():
                if 'level=ERROR' in log:
                    problems.append(dict(slot=tag,category='agent',detail=log.split('msg="')[-1].split('"')[0],width_ns=None))
            if int(row['setup_denials']):
                problems.append(dict(slot=tag,category='setup',detail=row['setup_denials']+' early cgroup invalidations',width_ns=None))
            if row['matches']!='True':
                problems.append(dict(slot=tag,category='contrary',detail=row['case'],width_ns=None))
            proof.append(dict(slot=tag,block=roster[i]['block'],case=row['case'],name=name,uid=row['uid'],
               decision_sha256=decision,policy_sha256=policy,issuer_pubkey_sha256=load(d/'issuer.json')['signer_sha256'],
               cgroups='|'.join(str(k) for k in sorted(ids)),monitor_epoch=load(d/'T-before.json')['status']['monitorEpoch'],
               reports=len(stream),final_api_sequence=seq,final_api_signature=verified,after_receipts=row['received'],
               after_errno=row['client_errno'],expected_observed=row['matches'],strict_eligible=row['clean']))
    assert all(a['worker_end_ns']<b['worker_start_ns'] for a,b in zip(controls,controls[1:]))
    assert len({r['name'] for r in proof})==len(trials)
    assert len({r['monitor_epoch'] for r in proof})==len({r['issuer_pubkey_sha256'] for r in proof})==1
    assert len(reports)==summary['signed_replayed']==sum(r['reports'] for r in proof)
    table(out/'controls.csv',controls)
    table(out/'traceability.csv',proof)
    with (out/'exceptions.csv').open('w',newline='') as f:
        writer=csv.DictWriter(f,fieldnames=['slot','category','detail','width_ns'],lineterminator='\n')
        writer.writeheader()
        writer.writerows(problems)
    print(f'{len(trials)} trial links, {len(controls)} idle snapshots including pilots, {len(problems)} items flagged')

if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('tool',type=Path)
    parser.add_argument('analysis',type=Path)
    parser.add_argument('out',type=Path)
    a=parser.parse_args()
    audit_set(a.tool.resolve(),a.analysis,a.out)
