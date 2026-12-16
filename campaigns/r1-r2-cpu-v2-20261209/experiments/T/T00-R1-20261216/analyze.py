"""Public replay with the frozen Go verifier and an independent Python Ed25519 check."""
from support import *
from oracle import valid,payload,sec,sha as digest_bytes
from concurrent.futures import ThreadPoolExecutor
import math
A,B='runtimeguard-worker-a','runtimeguard-worker-b'

def fingerprint(key):return digest_bytes(bytes.fromhex(key))
def inspect_live(tool,record,obj,pol,key):
    now=record['now']//10**9
    args=['--max-age','45s','--max-authorization-age','15s','--evidence-file','evidence.json','--policy-file','policy.json','--public-key-hex',key,'--now-unix',str(now)]
    assert record['options']==args and record['euid']!=0 and record['start']<record['end']
    assert record['rv']==obj['metadata']['resourceVersion'] and record['policy_rv']==pol['metadata']['resourceVersion']
    assert record['seq']==obj['status']['evidenceSequence']
    with tempfile.TemporaryDirectory() as work:
        for name,data in [('evidence',obj),('policy',pol)]:
            (Path(work)/(name+'.json')).write_text(json.dumps(data))
        run=subprocess.run([tool,*args],cwd=work,capture_output=True,text=True,timeout=20)
        assert [run.returncode,run.stdout,run.stderr]==[record[k] for k in ('rc','stdout','stderr')]
    report=json.loads(run.stdout)
    assert report==record['verdict']
    s=obj['status']
    age=now-sec(s['signature']['issuedAt'])
    beat=now-sec(s['lastHeartbeat'])
    auth=now-sec(s['lastAuthorizationSync'])
    fresh=0<=age<=45 and 0<=beat<=45 and 0<=auth<=15 and now<sec(s['signature']['expiresAt'])
    failed=[c['name'] for c in report['checks'] if not c['passed']]
    issue=next(c['message'] for c in report['checks'] if c['name']=='signature')
    return dict(age_s=age,heartbeat_s=beat,auth_s=auth,fresh=fresh,failed='|'.join(failed) or 'none',
        valid=report['valid'],compliant=report['authorized_and_compliant'],accepted=report['valid'] and report['authorized_and_compliant'],
        signature_detail=issue,rc=run.returncode)

def audit(d,tool):
    g=lambda key:load(d/(key+'.json'))
    plan=g('slot')
    name,case=plan['name'],plan['case']
    pin=load(here/'pins.json')
    old=(frozen/'retired.hex').read_text().strip()
    env=load(here/'enrolled.json')
    assert set(pin)=={A,B} and len({pin[A],pin[B],old})==3 and pin[A]==(d/'public.hex').read_text().strip()
    assert env['fingerprints']=={k:fingerprint(v) for k,v in pin.items()}
    pub=pin[A]
    signer={'other':pin[B],'retired':old,'counter':pub}[case]
    setup=g('setup')
    assert setup['boot']==env['pilot']['boot'] and setup['worker_boot']==env['worker']['boot']
    assert setup['name']==name and setup['case']==case and setup['field']==plan['changed_field']
    assert g('complete')['ok'] and g('complete')['elapsed_s']<=120 and g('end')['alive']
    pod=g('pod-before')
    assert pod==g('pod-after') and pod['running'] and pod['restarts']==0 and pod['node']==A and pod['image']==load(here/'images.json')['busybox']
    uid=pod['uid']
    p,post=g('P-before'),g('P-after')
    assert p['spec']==post['spec'] and p['metadata']['generation']==post['metadata']['generation'] and p['metadata']['uid']==post['metadata']['uid']
    assert p['spec']['binding']['nodeIdentity']==A and p['spec']['binding']['podUID']==uid and p['spec']['enforcementMode']=='enforce'
    assert g('D-before')==g('D-after') and g('D-before')['status']['decision']=='allow'
    assert g('D-before')['token_sha256']==g('issuer')['token_sha256'] and g('issuer')['uid']==uid
    hashes(d)
    events=[]
    ids=set(p['status']['appliedCgroupIDs'])
    for phase in ('before','after'):
        m=g('maps-'+phase)
        assert all(m[k]==env['maps'][k] for k in ('maps','hooks','boot'))
        normal,_,foreign=map_check(m,ids,setup['port'])
        assert normal and not foreign
        for kind in ('maps','control'):
            x=g(kind+'-'+phase)
            events.append((kind+'-'+phase,x['start'],x['end']))
    messages=lines(d/'client.jsonl')
    assert [r['label'] for r in messages]==['ready','before','after'] and len({r['pid'] for r in messages})==1
    markers=[r['marker'] for r in lines(d/'receiver.jsonl')]
    assert markers==[name+'-'+v for v in ('control-before','before','after','control-after')]
    for x in messages[1:]:
        assert x['ok'] and not x['errno']
        events.append(('client-'+x['label'],x['start'],x['end']))
    bounds,clock=timestamps(d,events)
    for stream in ('evidence','policy'):
        journal=lines(d/(stream+'.jsonl'))
        types=[r['type'] for r in journal]
        assert types[-1]=='COLLECTION_STOPPED' and 'WATCH_OPEN' in types and not set(types)&{'WATCH_GAP','WATCH_ERROR'}
    policy=[r['object'] for r in lines(d/'policy.jsonl') if 'object' in r]
    assert p in policy
    signed=[r['object'] for r in lines(d/'evidence.jsonl') if r.get('object',{}).get('status',{}).get('signature',{}).get('signature')]
    orig=g('T-before')
    assert orig in signed and valid(orig,pub)
    s=orig['status']
    assert orig['spec']['nodeName']==A and s['podUID']==uid and s['cgroupID'] in ids and s['policyGeneration']==p['metadata']['generation']
    assert s['agentIntegrity']['imageDigest']==load(here/'images.json')['agent'] and s['behavior']['connectAllowed']>0
    records=lines(d/'verdicts.jsonl')
    presented=g('mutation')['presented']
    assert [r['label'] for r in records]==(['before','after'] if presented else ['before'])
    positive=inspect_live(tool,records[0],orig,p,pub)
    outcome='unevaluated'
    reason='no matching API revision'
    negative=dict(age_s='NA',heartbeat_s='NA',auth_s='NA',failed='NA',signature_detail='NA',accepted='NA',valid='NA',compliant='NA',rc='NA',fresh='NA')
    rv='NA'
    if presented:
        candidate=g('T-after')
        rv=candidate['metadata']['resourceVersion']
        assert orig['spec']==candidate['spec'] and orig['metadata']['uid']==candidate['metadata']['uid']
        assert changes(s,candidate['status'],'status')==[plan['changed_field']]
        if case=='counter':
            assert candidate==g('retrieved') and g('response')['rc']==0
            saved=json.loads(g('response')['stdout'])
            assert saved['status']==candidate['status'] and saved['metadata']['resourceVersion']==rv!=orig['metadata']['resourceVersion']
            assert s['behavior']['connectAllowed']+1==candidate['status']['behavior']['connectAllowed']
            assert s['signature']==candidate['status']['signature'] and not valid(candidate,pub)
            assert digest_bytes(payload(candidate))!=s['signature']['payloadDigest']
            expected='payload digest mismatch'
        else:
            assert valid(candidate,signer) and not valid(candidate,pub) and payload(orig)==payload(candidate)
            expected='signature invalid'
        negative=inspect_live(tool,records[1],candidate,p,pub)
        if not positive['accepted'] or not positive['fresh']:reason='invalid positive control'
        elif not negative['fresh']:reason='outside freshness'
        elif negative['accepted']:outcome='unexpected_acceptance';reason='accepted'
        elif negative['failed']=='signature' and negative['signature_detail'].startswith(expected) and not negative['valid']:
            outcome='expected_rejection';reason=expected
        else:outcome='other_rejection';reason=negative['failed']
    else:assert case=='counter' and (d/'response.json').exists()
    row=dict(slot=d.name,block=plan['block'],case=case,uid=uid,node=A,expected_key=fingerprint(pub),signing_key=fingerprint(signer),
        cgroup=s['cgroupID'],generation=s['policyGeneration'],sequence=s['evidenceSequence'],rv_before=orig['metadata']['resourceVersion'],rv_after=rv,
        positive=positive['accepted'],positive_age_s=positive['age_s'],positive_heartbeat_s=positive['heartbeat_s'],positive_auth_s=positive['auth_s'],
        presented=presented,outcome=outcome,reason=reason,exchanges=clock['observed_exchanges'],requested=clock['requested_exchanges'],**negative)
    return row,bounds

def table(dest,rows):
    with dest.open('w') as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0]),lineterminator='\n')
        w.writeheader()
        w.writerows(rows)

def analyze(tool,out,n):
    out.mkdir(exist_ok=False)
    plan=list(csv.DictReader((frozen/'slots.csv').open()))
    env=load(here/'enrolled.json')
    ledger=lines(here/'ledger.jsonl')[:2*n]
    controls=[]
    dirs=[]
    for i,slot in enumerate(plan[:n]):
        tag=slot['slot']
        d=here/'records'/tag
        dirs.append(d)
        a,b=ledger[2*i:2*i+2]
        assert a['slot']==b['slot']==tag and a['event']=='started' and b['event']=='sealed'
        assert all(load(d/'slot.json')[k]==v for k,v in slot.items())
        subprocess.run(['sha256sum','-c','--quiet','SHA256SUMS'],cwd=d,check=True)
        assert b['sha256']==sha(d/'SHA256SUMS') and b['controls']=={p.name:sha(p) for p in (here/'between').glob(tag+'-*')}
        for phase in ('before','after'):
            snap=load(here/'between'/f'{tag}-{phase}.json')
            assert snap['agent']==env['agent'] and snap['signer']==env['signer']
            assert all(snap[k]['restarts']==0 and snap[k]['ready'] for k in ('agent','signer'))
            assert snap['idle'] and set(snap['ntp'].values())=={'yes'}
            data=snap['snapshot']['data']
            assert not any(data[k] for k in ('file_rules','exec_rules','net_rules'))
            controls.append(dict(slot=tag,phase=phase,rules=0,deny_configs=len(data['all_configs']),restarts=0))
    with ThreadPoolExecutor(4) as pool:
        results=list(pool.map(lambda d:audit(d,tool),dirs))
    rows=[r for r,e in results]
    events=[x for r,e in results for x in e]
    assert len({r['uid'] for r in rows})==n
    table(out/'trials.csv',rows)
    table(out/'events.csv',events)
    table(out/'controls.csv',controls)
    stats=[]
    for k in ('other','retired','counter'):
        selected=[r for r in rows if r['case']==k]
        count=collections.Counter(r['outcome'] for r in selected)
        total=len(selected)
        a=count['expected_rejection']
        z=1.959963984540054
        endpoints=[(a+z*z/2+sign*z*math.sqrt(a*(total-a)/total+z*z/4))/(total+z*z) for sign in (-1,1)] if total else ['NA','NA']
        stats.append(dict(case=k,planned=10,started=total,sealed=total,unattempted=10-total,interpretable=total-count['unevaluated'],
                    expected=a,unexpected_accept=count['unexpected_acceptance'],other_rejection=count['other_rejection'],
                    unevaluated=count['unevaluated'],positive=sum(r['positive'] for r in selected),wilson_low=endpoints[0],wilson_high=endpoints[1]))
    table(out/'counts.csv',stats)
    summary=dict(sealed=n,distinct_pods=len(rows),boundaries=len(controls),positive=sum(r['positive'] for r in rows),
                 expected=sum(r['expected'] for r in stats),events=len(events),usable=sum(e['usable_50ms'] for e in events),
                 max_width_ns=max(e['width_ns'] or 0 for e in events),requested=sum(r['requested'] for r in rows),exchanges=sum(r['exchanges'] for r in rows))
    (out/'summary.json').write_text(json.dumps(summary,indent=2)+'\n')
    print(summary)
if __name__=='__main__':analyze(Path(sys.argv[1]).resolve(),Path(sys.argv[2]),int(sys.argv[3]) if len(sys.argv)>3 else 30)
