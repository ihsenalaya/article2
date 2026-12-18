"""Evaluate report order at an observed result boundary, never by row position alone."""
import hashlib
import json
from datetime import datetime
from pathlib import Path

def need(ok,message):
    if not ok: raise ValueError(message)

def sha(b):return hashlib.sha256(b).hexdigest()

def tick(stamp):
    if type(stamp) is int:return stamp
    t=datetime.fromisoformat(stamp.replace('Z','+00:00'))
    need(t.tzinfo is not None,'missing clock domain')
    return int(t.timestamp())

def validate(rows,cut):
    """The cut binds to the fresh receipt and the unmodified archived report."""
    n=cut['sequence']
    need(type(n) is int and len(rows)>=n>=2 and type(cut['high_water']) is int
         and 0<cut['high_water']<n,'missing post-result report')
    need(cut['valid'] is True and cut['authorized_and_compliant'] is True
         and rows[n-1]['verified_live'] is True and rows[n-1]['sha256']==cut['report_sha256'],'unverified cut')
    need(cut['output_ns']<cut['verified_ns'] and cut['verified_ns']<cut['limit_ns'],'stale cut')
    revoked=False
    for i,r in enumerate(rows,1):
        need(type(r['sequence']) is int and r['sequence']==i,'gap, rollback or duplicate')
        need(r['valid'] is True and r['conformance']=='conform','invalid or nonconforming T')
        if r['authorization']=='authorized':
            need(not revoked and r['compliant'] is True,'reactivation or contradiction')
        else:
            need(i>n and r['authorization']=='revoked' and r['compliant'] is False,
                 'authorization not demonstrated through result')
            revoked=True
    return dict(through=n,after=len(rows)-n,revoked=sum(r['authorization']=='revoked' for r in rows))

def identity(items,cut):
    """Use report sequence within the bound epoch. Never compare VM monotonic clocks."""
    n=cut['sequence']
    need(len(items)>=n and n>0,'unrecoverable cut')
    for item in items:
        s=item['status']
        need((s['podUID'],s['monitorEpoch'],s['cgroupID'],s['policyGeneration'],s['trustBinding'],
              s['decisionHash'],s['policyHash'],s['agentIntegrity']['imageDigest'])==
             tuple(cut[k] for k in ('uid','epoch','leaf','generation','binding','decision','policy','agent')),
             'report identity drift')
        need(s['agentIntegrity']['digestVerified'] is True and s['evidenceMode']=='real'
             and not s.get('lossUnknown') and not s.get('eventsDroppedSinceLastEvidence'),'loss or degraded report')
    status=items[n-1]['status']
    need(status['signature']['payloadDigest']==cut['digest'] and
         status['evidenceSequence']==n,'wrong signed report')
    # Both timestamps here are produced by the worker. Use full-second lower bounds.
    need(min(tick(status['signature']['issuedAt']),tick(status['lastHeartbeat']))*10**9>cut['worker_read_ns'],
         'ambiguous worker timestamp')

def verify_files(w,rows):
    read=lambda p:json.loads(p.read_bytes())
    cut=read(w/'result-boundary.json')
    uid=read(w/'pod-record')['uid']
    need(uid==cut['uid'] and sha((w/'result').read_bytes())==cut['result_sha256'],'result substitution')
    area=w/'archive'/uid
    data=sorted(area.glob('*.published.json'))
    need(len(data)==len(rows),'report count')
    items=[]
    for i,(r,f) in enumerate(zip(rows,data),1):
        need(f.name=='%020d.published.json'%i and sha(f.read_bytes())==r['sha256'],'archive drift')
        obj=read(f)
        s=obj['status']
        need(s['evidenceSequence']==i and s['authorizationState']==r['authorization']
             and s['conformance']==r['conformance'],'summary drift')
        if i<=cut['sequence']:
            receipt=read(area/('%020d.verified'%i))
            need(receipt['raw']==r['sha256'] and receipt['valid'] is True and
                 receipt['authorized_and_compliant'] is True,'prefix not verified live')
        items.append(obj)
    identity(items,cut)
    return validate(rows,cut)
