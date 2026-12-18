"""Controller-side post-result fence, with no change to the workload or policy."""
import json,re,time
from pathlib import Path
from retirement import need,sha,tick

def mark(w,epoch,prior,deadline,ssh,kub,drain,exe,save):
    read=lambda p:json.loads(p.read_bytes())
    start=time.monotonic_ns()
    ttl=deadline-time.time()
    limit=start+int(ttl*10**9)
    need(ttl>2,'insufficient fresh permit window')
    r=read(w/'pod-record')
    uid=r['uid']
    need(re.fullmatch('[a-f0-9-]{36}',uid) is not None,'UID')
    # The output file must already exist before observing the host spool.
    result=sha((w/'result').read_bytes())
    def observe():
        raw=kub('-n aiops-system get runtimeplacementevidences -o json')
        tip,=[x for x in json.loads(raw)['items'] if x.get('status',{}).get('podUID')==uid]
        return tip
    before=observe()
    save(w/'result-api-before',before)
    script="""python3 -IB - <<'PY'
import os,time,json,re
from pathlib import Path
folder=Path('/var/lib/runtime-guard-agent/h100-reports')/'UID_HERE'
seq=[int(x.name.split('.')[0]) for x in folder.iterdir() if re.fullmatch(r'[0-9]{20}[.](prepared|published)[.]json',x.name)]
print(json.dumps(dict(high=max(seq),boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),utc=time.time_ns())))
PY""".replace("UID_HERE",uid)
    bound=json.loads(ssh(script,timeout=4))
    save(w/'result-spool',bound)
    obs=read(w/'observation')
    s=before['status']
    need(bound['boot']==obs['Boot'] and s['monitorEpoch']==epoch and s['evidenceSequence']>=prior
        and s['authorizationState']=='authorized' and s['conformance']=='conform','inactive at result')
    high=max(s['evidenceSequence'],bound['high'])
    while time.monotonic_ns()<limit-1_000_000_000 and time.time()<deadline-1:
        tip=observe()
        state=tip['status']
        save(w/('result-tip-%d'%time.monotonic_ns()),tip)
        need(tip['metadata']['uid']==before['metadata']['uid'] and state['monitorEpoch']==epoch
             and state['authorizationState']=='authorized' and state['conformance']=='conform'
             and state['evidenceSequence']>=s['evidenceSequence'],'noncompliance or changed report before fence')
        if state['evidenceSequence']<=high or min(tick(state['signature']['issuedAt']),
                tick(state['lastHeartbeat']))*10**9<=bound['utc']:
            time.sleep(.15)
            continue
        verified=drain(w,ssh,exe,tip,epoch)
        end=time.monotonic_ns()
        n=state['evidenceSequence']
        need(verified['count']==n and verified['uid']==uid and verified['valid'] is True
             and verified['authorized_and_compliant'] is True and end<limit and time.time()<deadline,
             'verification not fresh')
        pub=w/'archive'/uid/('%020d.published.json'%n)
        cut=dict(uid=uid,epoch=epoch,leaf=str(verified['leaf']),generation=verified['generation'],
            binding=verified['binding_hash'],decision=verified['decision_hash'],policy=verified['policy_hash'],
            agent=verified['agent'],sequence=n,high_water=high,worker_read_ns=bound['utc'],output_ns=start,
            verified_ns=end,limit_ns=limit,digest=verified['digest'],report_sha256=sha(pub.read_bytes()),
            result_sha256=result,valid=verified['valid'],authorized_and_compliant=verified['authorized_and_compliant'])
        save(w/'result-boundary.json',cut)
        return
    raise TimeoutError('no post-result T before expiry')
