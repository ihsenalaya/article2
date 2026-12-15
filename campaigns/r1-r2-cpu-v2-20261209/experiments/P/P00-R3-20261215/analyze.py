"""Audit signed P journals, map contents, witness behavior and timing offline."""
import argparse,collections,copy,csv,datetime,hashlib,json,re,statistics,subprocess,sys,tempfile
from pathlib import Path
here=Path(__file__).resolve().parent
campaign=here.parents[2]
frozen=campaign/'protocol/P00-R3-20261215'
sys.path[:0]=[str(campaign/'scripts'),str(campaign/'qcpu/timing')]
from appraise_evidence import verify
from bounds import map_event,causal_window
from replay_private_clocks import summarize

def load(p):
    return json.loads(p.read_bytes())

def lines(p):
    return [json.loads(v) for v in p.read_bytes().splitlines()]

def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def changes(a,b,path=''):
    if a==b:return []
    if isinstance(a,dict) and isinstance(b,dict):
        return [v for k in sorted(a.keys()|b.keys()) for v in changes(a.get(k),b.get(k),path+'.'+k)]
    return [path]

def as_int(n):
    return int(n,0) if isinstance(n,str) else n

def fnv1a(path):
    value=14695981039346656037
    for byte in path.encode():
        value=((value^byte)*1099511628211)%(1<<64)
    return value

def map_check(snap,ids,port):
    data=snap['data']
    assert {'lsm_exec','lsm_file_open','lsm_connect'}==set(snap['hooks'])
    assert set(data['configs'])==ids
    configs=[[as_int(b) for b in data['configs'][i]['value']] for i in sorted(ids)]
    grants={};unrelated=set()
    for table in ('exec_rules','file_rules','net_rules'):
        entries=[r['formatted'] for r in data[table]]
        unrelated.update(str(r['key']['cgroup_id']) for r in entries if str(r['key']['cgroup_id']) not in ids)
        grants[table]=[r for r in entries if str(r['key']['cgroup_id']) in ids]
    normal=all(v==[1,0,0,0,0,0,0,0] for v in configs)
    normal=normal and all({str(r['key']['cgroup_id']) for r in rows}==ids and len(rows)==len(ids)
                          and all(r['value']['allow']==1 for r in rows) for rows in grants.values())
    normal=normal and all(r['key']['dest_port']==port and r['key']['dest_addr_v4']==503393290
                          for r in grants['net_rules'])
    for key,path in [('exec_rules','/bin/sleep'),('file_rules','/etc/hosts')]:
        normal=normal and all(r['key']['path_hash']==fnv1a(path) for r in grants[key])
    denied=all(v==[1,0,0,0,0,0,1,0] for v in configs) and not any(grants.values())
    return normal,denied,unrelated

def timestamps(d,events):
    setup=load(d/'setup.json')
    boot=setup['worker_boot']
    samples=lines(d/'anchors.jsonl')
    report=summarize(dict(reference='pilot',observations=[dict(node='worker',samples=samples,
                      workload_created_before_probes=True,workload_created_after_probes=True)]))['nodes']['worker']
    anchors=[(r[t]['monotonic_ns'],causal_window(r),boot) for r in samples if r['status']=='observed' for t in ('t2','t3')]
    measures=[]
    def add(label,x,y):
        a=map_event(x,anchors,boot);b=map_event(y,anchors,boot)
        left,right=(a[0],b[1]) if a and b else (None,None)
        width=right-left if a and b else None
        measures.append(dict(slot=d.name,event=label,worker_earliest_ns=x,worker_latest_ns=y,
                             pilot_lower_ns=left,pilot_upper_ns=right,width_ns=width,
                             usable_50ms=width is not None and 0<=width<=50_000_000))
    for label,x,y in events:add(label,x,y)
    return measures,report

def audit(d,tool,work):
    g=lambda key:load(d/(key+'.json'))
    slot=g('slot');name=slot['name'];case=slot['case'];field=slot['changed_field']
    setup=g('setup');pod=g('pod-before');uid=pod['uid']
    d0,d1=g('D-before'),g('D-after')
    p0,p1=g('P-before'),g('P-after')
    t0,t1=g('T-before'),g('T-after')
    s0,s1=t0['status'],t1['status']
    m0,m1=g('maps-before'),g('maps-after')
    before,after=p0['metadata']['generation'],p1['metadata']['generation']
    ids=set(p0['status']['appliedCgroupIDs'])
    assert ids and s0['cgroupID'] in ids and g('pod-after')==pod and pod['running']
    images=load(here/'images.json')
    assert pod['restarts']==0 and pod['image']==images['busybox'] and pod['node']=='runtimeguard-worker-a'
    assert s1['cgroupID'] in ids
    for report in (s0,s1):
        integrity=report['agentIntegrity']
        assert integrity['digestVerified'] and integrity['imageDigest']==images['agent']
    assert uid==p0['spec']['binding']['podUID']==s0['podUID']==s1['podUID']
    assert m0['boot']==m1['boot']==setup['worker_boot'] and m0['maps']==m1['maps'] and m0['hooks']==m1['hooks']
    assert p0['metadata']['uid']==p1['metadata']['uid'] and after==before+1
    assert (s0['policyGeneration'],s1['policyGeneration'])==(before,after)
    assert d0['token_sha256']==d1['token_sha256'] and d0['spec']==d1['spec']
    assert d0['metadata']['uid']==d1['metadata']['uid'] and d0['status']['decision']=='allow'
    changed=changes(p0['spec'],p1['spec'],'P.spec')
    if case!='status':
        assert d0==d1 and changed==[field],(d.name,changed)
        if case=='rule':assert p1['spec']['exec']['allowedPaths']==p0['spec']['exec']['allowedPaths']+['/bin/true']
        if case=='mode':assert p1['spec']['enforcementMode']=='audit'
        if case=='hash':
            tag=field.split('.')[-1]
            old,new=[p['spec']['derivation'][tag] for p in (p0,p1)]
            assert old[0]!=new[0] and old[1:]==new[1:]
    else:
        assert d1['status']['decision']=='revoked' and p1['status']['decision']=='rejected' and p1['spec']['binding']=={}
    assert p0['spec']['enforcementMode']=='enforce' and p0['status']['evidenceMode']=='real'
    spec=p0['spec']
    assert spec['exec']==dict(defaultAction='deny',allowedPaths=['/bin/sleep'])
    assert spec['fileAccess']==dict(defaultAction='deny',allowedPathPrefixes=['/etc/hosts'])
    assert spec['networkEgress']==dict(defaultAction='deny',allowedCIDRs=['10.44.1.30/32'],allowedPorts=[setup['port']])
    normal,_,foreign=map_check(m0,ids,setup['port'])
    restored,denied,_=map_check(m1,ids,setup['port'])
    assert normal
    messages=lines(d/'client.jsonl');client={r['label']:r for r in messages}
    assert len({r['pid'] for r in messages})==1 and client['before']['ok']
    labels=['ready','before','after']+(['exec'] if case=='rule' else [])
    assert [r['label'] for r in messages]==labels
    assert all(client[tag]['marker']==name+'-'+tag for tag in labels[1:])
    assert all(client[a]['end']<=client[b]['start'] for a,b in zip(labels[1:],labels[2:]))
    observed=collections.Counter(r['marker'] for r in lines(d/'receiver.jsonl'))
    for tag in ('before','control-before','control-after','control-flush'):assert observed[name+'-'+tag]==1
    rx={r['marker']:r['mono'] for r in lines(d/'receiver.jsonl')}
    mutation=g('mutation')
    assert mutation['field']==field
    assert rx[name+'-control-before']<client['before']['pilot_start']<=rx[name+'-before']<=client['before']['pilot_end']
    assert client['before']['pilot_end']<mutation['completed']<client['after']['pilot_start']
    assert client[labels[-1]]['pilot_end']<rx[name+'-control-after']<rx[name+'-control-flush']<=g('end')['mono']
    assert rx[name+'-control-flush']-client[labels[-1]]['pilot_end']>=10**10
    assert m0['end']<client['before']['start']<client['before']['end']<m1['start']<m1['end']<client['after']['start']
    assert g('end')['alive'] and g('end')['window_ns']>=10**10
    assert g('complete')['ok'] and g('complete')['elapsed_s']<=120
    events=[('client-'+k,r['start'],r['end']) for k,r in client.items() if k!='ready']
    for label in ('control-before','control-after','control-flush','maps-before','maps-after'):
        row=g(label);events.append((label,row['start'],row['end']))
    invalid={};prior=0
    for line in (d/'agent.log').read_text().splitlines():
        if 'msg="cgroup invalidation"' not in line:continue
        kv=dict(re.findall(r'(\w+)=([^ ]+)',line))
        cid=kv['cgroupID'];a=int(kv['before_ns']);b=int(kv['after_ns'])
        assert kv['clock']=='CLOCK_MONOTONIC' and kv['clean']=='true' and 0<a<=b
        # The unbound first-generation policy can be denied during setup.
        # Keep those timestamps but require a subsequent verified baseline.
        if b<m0['start']:
            prior+=1
            events.append(('setup-denial-'+cid,a,b))
            continue
        assert a>client['before']['end'] and cid not in invalid
        invalid[cid]=b
        events.append(('invalidate-'+cid,a,b))
    bounds,clock=timestamps(d,events)
    for stream in ['policy','evidence']:
        types=[r['type'] for r in lines(d/(stream+'.jsonl'))]
        assert types[-1]=='COLLECTION_STOPPED' and 'WATCH_OPEN' in types and not set(types)&{'WATCH_GAP','WATCH_ERROR'}
    ps=[r['object'] for r in lines(d/'policy.jsonl') if 'object' in r]
    assert p0 in ps and p1 in ps
    signed=[r for r in lines(d/'evidence.jsonl') if r.get('object',{}).get('status',{}).get('signature',{}).get('signature')]
    live=lines(d/'verdicts.jsonl')
    assert [r['label'] for r in live]==['before','after']
    for obj,p,record in zip((t0,t1),(p0,p1),live):
        assert obj in [r['object'] for r in signed]
        assert record['rv']==obj['metadata']['resourceVersion'] and record['policy_rv']==p['metadata']['resourceVersion']
        v,rc,_=verify(tool,(d/'public.hex').read_text().strip(),work,obj,p,record['now']//10**9)
        assert v==record['verdict'] and rc==record['rc']
    chain=[];last=''
    for i,r in enumerate(signed,1):
        obj=r['object'];s=obj['status']
        assert s['evidenceSequence']==i and s.get('previousEvidenceDigest','')==last and s['podUID']==uid
        assert s['monitorEpoch']==s0['monitorEpoch'] and s['monitorID']==s0['monitorID']
        last=s['signature']['payloadDigest']
        policy=next((x for x in ps if x['metadata']['generation']==s['policyGeneration']),None)
        assert policy is not None
        now=int(datetime.datetime.fromisoformat(r['received_utc'][:19]+'+00:00').timestamp())
        v,rc,_=verify(tool,(d/'public.hex').read_text().strip(),work,obj,policy,now)
        checks={c['name']:c['passed'] for c in v['checks']}
        assert checks['signature'] and checks['policy-generation']
        chain.append(dict(slot=d.name,seq=i,generation=s['policyGeneration'],valid=v['valid'],
                     authorized_and_compliant=v['authorized_and_compliant'],signature=checks['signature'],
                     failed='|'.join(k for k,b in checks.items() if not b),state=s['authorizationState'],
                     drop_count=s.get('dropCount',0),pod_uid=uid))
    assert live[0]['verdict']['valid'] and live[0]['verdict']['authorized_and_compliant']
    lastv=live[1]['verdict']
    failures=[c['name'] for c in lastv['checks'] if not c['passed']]
    preserved=all(s0[k]==s1[k]==p0['spec']['derivation'][k] for k in ('decisionHash','policyHash'))
    behavior=s1.get('behavior',{})
    eperm=client['after']['errno']==1 and not client['after']['ok']
    count=observed[name+'-after']
    ordered=set(invalid)==ids and client['after']['start']>max(invalid.values(),default=0)
    if case=='hash':
        expected='decision-hash' if field.endswith('decisionHash') else 'policy-hash'
        match=preserved and failures==[expected] and not lastv['valid']
    else:
        match=preserved and denied and ordered and eperm and count==0 and behavior.get('connectDenied',0)>0
        if case=='rule':
            match=match and client['exec']['errno']==1 and behavior.get('execDenied',0)>0
        if case=='status':
            match=match and s1['authorizationState']=='revoked' and bool(s1.get('revokedAt'))
        else:
            match=match and 'policy denied' in (d/'agent.log').read_text()
    summary=dict(slot=d.name,case=case,field=field,uid=uid,cgroups=len(ids),foreign_ids='|'.join(sorted(foreign)),
                 clean=not foreign,before_gen=before,after_gen=after,published_mode=p1['spec']['enforcementMode'],
                 setup_denials=prior,override=denied,grant_kept=restored,invalidations=len(invalid),after_all=ordered if invalid else None,
                 client_errno=client['after']['errno'],received=count,exec_errno=client.get('exec',{}).get('errno'),
                 state=s1['authorizationState'],connect_denied=behavior.get('connectDenied',0),signed=len(chain),
                 failed='|'.join(failures),valid=lastv['valid'],authorized_and_compliant=lastv['authorized_and_compliant'],
                 matches=bool(match),window_ns=g('end')['window_ns'],elapsed_s=g('complete')['elapsed_s'],
                 samples=clock['observed_exchanges'],requested=clock['requested_exchanges'])
    return summary,chain,bounds,clock

def table(path,data):
    with path.open('w',newline='') as stream:
        writer=csv.DictWriter(stream,fieldnames=list(data[0]),lineterminator='\n')
        writer.writeheader()
        writer.writerows(data)

def main(tool,out,limit):
    assert sha(tool)+'  images/verify-evidence' in (frozen/'checks/binaries.sha256').read_text().splitlines()
    roster=list(csv.DictReader((frozen/'slots.csv').open()))
    assert 0<limit<=len(roster)==40
    out.mkdir(exist_ok=True)
    env=load(here/'enrolled.json')
    ledger=[v for v in lines(here/'ledger.jsonl') if int(v['slot'][2:])<=limit]
    assert len(ledger)==2*limit
    if limit==40:assert len(lines(here/'ledger.jsonl'))==80
    slots=[];reports=[];events=[];clocks={};ids=set();residual=set();seen=set()
    with tempfile.TemporaryDirectory() as work:
        for i,row in enumerate(roster[:limit]):
            slot=row['slot'];d=here/'records'/slot
            started,sealed=ledger[2*i:2*i+2]
            assert started['event']=='started' and sealed['event']=='sealed' and started['slot']==sealed['slot']==slot
            assert sha(d/'SHA256SUMS')==sealed['sha256']
            subprocess.run(['sha256sum','-c','--quiet','SHA256SUMS'],cwd=d,check=True)
            assert all(load(d/'slot.json')[k]==v for k,v in row.items())
            assert (d/'public.hex').read_bytes()==(campaign/'qcpu/cloud/records/run-02/runtimeguard-worker-a/public.hex').read_bytes()
            assert load(d/'setup.json')['worker_boot']==env['worker']['boot'] and load(d/'setup.json')['boot']==env['pilot']['boot']
            controls={p.name:sha(p) for p in (here/'between').glob(slot+'-*')}
            assert len(controls) in (3,4) and controls==sealed['controls']
            for phase in ('before','after'):
                check=load(here/'between'/(slot+'-'+phase+'.json'))
                assert check['phase']==phase and check['slot']==slot and check['idle']
                assert check['agent']==env['agent'] and check['agent']['ready'] and check['agent']['restarts']==0
                assert check['agent']['image']==load(here/'images.json')['agent']
                assert check['ntp']=={'pilot':'yes','worker':'yes'}
                if phase=='after':assert check['name']==load(d/'slot.json')['name']
                snap=check['snapshot']
                assert all(snap[k]==env['maps'][k]==load(d/'maps-before.json')[k] for k in ('maps','hooks','boot'))
                assert not any(snap['data'][k] for k in ('net_rules','file_rules','exec_rules'))
            issuer=load(d/'issuer.json')
            assert issuer['verified'] and issuer['token_sha256']==load(d/'D-before.json')['token_sha256']
            assert issuer['uid']==load(d/'pod-before.json')['uid']
            for v in lines(d/'verdicts.jsonl'):
                assert json.loads(v['stdout'])==v['verdict']
                assert v['options'][-1]==str(v['now']//10**9) and v['options'][-3]==(d/'public.hex').read_text().strip()
            r,c,e,b=audit(d,tool,Path(work))
            assert r['uid'] not in seen
            seen.add(r['uid'])
            live=set(load(d/'maps-before.json')['data']['configs'])
            assert not (live & (ids|residual))
            ids.update(live)
            residual.update(filter(None,r['foreign_ids'].split('|')))
            slots.append(r);reports+=c;events+=e;clocks[slot]=b
    table(out/'trials.csv',slots);table(out/'reports.csv',reports);table(out/'events.csv',events)
    (out/'clocks.json').write_text(json.dumps(clocks,indent=2)+'\n')
    bycase=[]
    for case in ('rule','mode','hash','status'):
        current=[r for r in slots if r['case']==case]
        bycase.append(dict(case=case,planned=10,started=len(current),sealed=len(current),
                      target_matches=sum(r['matches'] for r in current),strict_eligible=sum(r['clean'] for r in current),
                      contrary=sum(r['clean'] and not r['matches'] for r in current),
                      strict_matches=sum(r['clean'] and r['matches'] for r in current),
                      flagged=sum(not r['clean'] for r in current),remaining=10-len(current)))
    table(out/'counts.csv',bycase)
    summary=dict(planned=40,sealed=len(slots),strict_eligible=sum(r['clean'] for r in slots),
                 boundaries=2*len(slots),agent_restarts=env['agent']['restarts'],distinct_uids=len(seen),distinct_cgroups=len(ids),
                 target_matches=sum(r['matches'] for r in slots),strict_matches=sum(r['matches'] and r['clean'] for r in slots),
                 signed_replayed=len(reports),dropped_max=max(r['drop_count'] for r in reports),
                 probes_requested=sum(r['requested'] for r in slots),probes_observed=sum(r['samples'] for r in slots),
                 events=len(events),usable_50ms=sum(r['usable_50ms'] for r in events),
                 maximum_width_ns=max(r['width_ns'] or 0 for r in events),unbounded=sum(r['width_ns'] is None for r in events),
                 rejected_after=sum(not r['valid'] for r in slots),
                 appraisals_replayed=len(slots)*2,
                 hash_local_success=sum(r['case']=='hash' and r['grant_kept'] and r['received']==1 and r['client_errno']==0 for r in slots),
                 status_revoked=sum(r['case']=='status' and r['state']=='revoked' for r in slots),
                 overrides=sum(r['override'] for r in slots),before_after_pairs=sum(r['invalidations'] for r in slots))
    (out/'summary.json').write_text(json.dumps(summary,indent=2)+'\n')
    print(json.dumps(summary))
if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('tool',type=Path)
    parser.add_argument('output',type=Path)
    parser.add_argument('--limit',type=int,default=40)
    a=parser.parse_args()
    main(a.tool.resolve(),a.output,a.limit)
