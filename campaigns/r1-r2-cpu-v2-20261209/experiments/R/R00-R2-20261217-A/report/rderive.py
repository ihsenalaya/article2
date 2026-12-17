"""First revoked evidence report of an R slot, derived from the raw archive (stdlib only).

The audit of the series (raudit.py) reports the delays of the grid, of the agent's observation and of the revocation. The signed evidence
that follows the revocation is archived as raw records (evidence.jsonl, verdicts.jsonl, the agent log) and is read here, the same way for
every slot:

  seq / revoked_at   the first signed report whose authorization state is `revoked` (lowest evidenceSequence), and the agent's revokedAt.
  signed             the agent's signing of that report (agent log `R publication`, worker clock, bracketed on the pilot clock).
  published          the agent's write of that report to the API server was acknowledged (`ack_ns`, same bracket).
  verified           the pilot finished the external verification of that report (verdicts.jsonl `later`, pilot clock, no bridge).
All delays are intervals [lower, upper] in ms from the request: lower = low edge - request end, upper = high edge - request begin."""
import bisect,json,re
from pathlib import Path

def rows(path):
    p=Path(path)
    return [json.loads(x) for x in p.read_bytes().splitlines() if x.strip()] if p.exists() else []

def bridge(d):
    obs=[]
    for r in rows(d/'anchors.jsonl'):
        if r.get('status')!='observed':continue
        t1,t2,t3,t4=(r[k]['monotonic_ns'] for k in ('t1','t2','t3','t4'))
        if not (t1<=t4 and t2<=t3):continue
        for k in ('t2','t3'):obs.append((r[k]['monotonic_ns'],(t1,t4)))
    obs.sort(key=lambda z:z[0])
    ts=[a for a,_ in obs]
    def bound(ns):
        i=bisect.bisect_left(ts,ns-1000)-1;j=bisect.bisect_right(ts,ns+1000)
        if not 0<=i<j<len(ts):return None
        return obs[i][1][0],obs[j][1][1]
    return bound

def first_revoked(d):
    """(sequence, resourceVersion, revokedAt) of the first revoked signed report, or None."""
    best=None
    for r in rows(d/'evidence.jsonl'):
        o=r.get('object') or {}
        s=o.get('status') or {}
        if r.get('type') not in ('ADDED','MODIFIED') or not (s.get('signature') or {}).get('signature'):continue
        if s.get('authorizationState')=='revoked' and s.get('revokedAt'):
            seq=s.get('evidenceSequence')
            if best is None or seq<best[0]:best=(seq,o['metadata']['resourceVersion'],s['revokedAt'])
    return best

def publication(d,seq):
    for line in (d/'agent.log').read_text().splitlines():
        if ' msg="R publication"' in line:
            f=dict(re.findall(r'(\w+)=(\S+)',line))
            if f.get('seq')==str(seq) and f.get('ok')=='true':return f
    return None

def stages(d):
    """Dict of what could be derived; empty entries are absent evidence, not errors."""
    d=Path(d)
    rev=json.loads((d/'revoke.json').read_text())
    begin,end=rev['request_begin'],rev['request_end']
    out=dict(seq=None,revoked_at=None)
    fr=first_revoked(d)
    if not fr:return out
    seq,rv,revoked_at=fr
    out.update(seq=seq,revoked_at=revoked_at)
    ms=lambda lo,hi:[round((lo-end)/1e6,3),round((hi-begin)/1e6,3)]
    bound=bridge(d)
    pub=publication(d,seq)
    if pub:
        for label,key in (('signed','sign_to_ns'),('published','ack_ns')):
            if pub.get(key,'').isdigit():
                b=bound(int(pub[key]))
                if b:out[label]=ms(*b)
    for v in rows(d/'verdicts.jsonl'):
        if v.get('label')=='later' and v.get('rv')==rv and 'verdict' in v:
            out['verified']=ms(v['begin_mono'],v['end_mono'])
            out['verdict_valid']=v['verdict']['valid']
            out['verdict_authorized_and_compliant']=v['verdict']['authorized_and_compliant']
            break
    return out

if __name__=='__main__':
    import sys
    print(json.dumps(stages(sys.argv[1]),indent=1,sort_keys=True))
