"""Read-only native report and per-lot signature adapter. Never returns a key.
The platform verifier supplies enrollment and the measured public point independently.
Archived evidence must only be used by the historical replay below.
"""
import base64,hashlib,sys,json,time,subprocess
from pathlib import Path
from datetime import datetime
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from common import canon,check,digest,raw,load,pss
ROOT=Path(__file__).resolve().parent.parent
sys.path[:0]=[str(ROOT/'H100-activation-20261218-A4'),str(ROOT/'H100-launch-20261218-A9')]
import reports,review9
PIN='63294ae75a9f3848aa87acaed6402611711c1614f3b20b2c20f0fdc181fb4a47'

def sha(data):
    return hashlib.sha256(data).hexdigest()

def validate_identity(item,session,binding):
    s=item['status']
    for k,j in [('Decision','decisionHash'),('Policy','policyHash'),('Cgroup','cgroupID'),('UID','podUID'),('Generation','policyGeneration')]:
        check(type(session[k])==type(s[j]) and s[j]==session[k],j)
    check(item['spec']['nodeName']==session['Node'] and s['trustBinding']==binding and s['evidenceMode']=='real','native binding')
    check(type(s['evidenceSequence']) is int and s['evidenceSequence']>0,'report sequence')
    return s

def assess(s,result,now):
    if result.get('valid') is not True or result.get('signature_verified') is not True:return 'T.invalid'
    if s.get('lossUnknown',False) is not False or s.get('eventsDroppedSinceLastEvidence',0)!=0 or s['conformance']=='incomplete':return 'T.incomplete'
    for t in (s['lastHeartbeat'],s['signature']['issuedAt']):
        if not 0<=now-review9.historical(t)<=15:return 'T.stale'
    if now>review9.historical(s['signature']['expiresAt']):return 'T.stale'
    if s['authorizationState']!='authorized':return 'T.inactive'
    if s['conformance']=='violation':return 'T.violation'
    if s['conformance']!='conform' or result.get('authorized_and_compliant') is not True:return 'T.noncompliant'
    return 'T.conforming'

def countersign_bytes(enrollment,report_bytes,q):
    # This never edits the native signed record. The delivery counter differs from the native sequence.
    ctx=enrollment['session']
    s=validate_identity(reports.strict(report_bytes),ctx,enrollment['binding'])
    check(q['session']==ctx['ID'] and q['nonce'] not in (ctx['Nonce'],enrollment['challenge']),'session')
    check(type(q['sequence']) is int and q['sequence']>0 and type(q['lot']) is int and 1<=q['lot']<=10,'request counters')
    check(q['arm']=='guard' and len(bytes.fromhex(q['nonce']))==32 and len(bytes.fromhex(q['box_digest']))==32,'request scope')
    return canon(dict(domain='RuntimeGuard/E10/key-request/v1',session=ctx,challenge=enrollment['challenge'],
                      binding=enrollment['binding'],evidence_commitment=enrollment['evidence'],request=q,
                      native_sequence=s['evidenceSequence'],native_sha256=sha(report_bytes)))

def check_companion(enrollment,point,recipient,q,pending,report_bytes,signature,pop):
    # Called only by the verifier, after independent enrollment, current native chain and active-D checks.
    check(canon(q)==canon(pending),'unexpected request')
    check(sha(raw(recipient))==enrollment['session']['Recipient'],'recipient')
    load(recipient).verify(raw(pop),canon(q),pss(),hashes.SHA256())
    key=ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(),bytes.fromhex(point))
    key.verify(raw(signature),countersign_bytes(enrollment,report_bytes,q),ec.ECDSA(hashes.SHA256()))
    return digest(q)

def historical(folder,exe):
    check(sha(exe.read_bytes())==PIN,'unexpected verifier')
    inventory=review9.audit_run(folder,exe)
    check(inventory==review9.read(folder/'review-all.json'),'A11 replay drift')
    from collections import Counter
    counts,expired=Counter(),Counter()
    for trial in inventory:
        p=folder/trial['trial']
        ctx=review9.read(p/'expected')['Verifier']['Session']
        a=review9.read(p/'external')
        check(ctx['KeyName']==a['KeyName'] and ctx['Assignment']==a['Assignment'] and ctx['ID']==a['Session'],'session pins')
        for r in trial['reports']:
            f=p/'archive'/ctx['UID']/('%020d.published.json'%r['sequence'])
            data=f.read_bytes()
            check(sha(data)==r['sha256'],'bytes')
            s=validate_identity(reports.strict(data),ctx,a['Binding'])
            check(r['verification']['signature_verified'] is True,'native signature')
            counts[assess(s,r['verification'],review9.historical(s['signature']['issuedAt']))]+=1
            expired[assess(s,r['verification'],int(time.time()))]+=1
    check(sum(counts.values())==100 and expired['T.stale']==100,'archive freshness')
    return dict(scope='A11 replay only',verifier_sha256=PIN,at_issue=dict(counts),current=dict(expired),
                historical_signatures_checked=100,live_key_grants=0,hardware_E10_trials=0)
if __name__=='__main__':
    check(__debug__,'do not disable review assertions')
    print(json.dumps(historical(Path(sys.argv[1]),Path(sys.argv[2])),sort_keys=True,indent=2))
