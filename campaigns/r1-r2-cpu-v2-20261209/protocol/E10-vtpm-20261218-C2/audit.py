"""Independent, local replay. A historical receipt can never grant a new key."""
from broker import *
from collections import Counter
import re
from cryptography.hazmat.primitives.asymmetric import padding,ec,utils
from cryptography.hazmat.primitives import serialization
from datetime import datetime
def unix(t):return int(datetime.fromisoformat(t.replace('Z','+00:00')).timestamp())
def verify_native(r,registration):
    en=registration['enrollment']
    item=reports.strict(r)
    s=validate_identity(item,en['session'],en['binding'])
    m=item['spec']
    a=s['signature']
    b=s.get('behavior',{})
    p=dict(schema_version='runtime-placement-evidence/v1',policy_ref_name=m['policyRef']['name'],
        policy_ref_namespace=m['policyRef']['namespace'],target_ref_name=m['targetRef']['name'],
        target_ref_namespace=m['targetRef']['namespace'],decision_id=s['decisionID'],decision_hash=s['decisionHash'],
        policy_hash=s['policyHash'],policy_generation=s['policyGeneration'],monitor_id=s['monitorID'],node_name=m['nodeName'],
        pod_uid=s['podUID'],cgroup_id=s['cgroupID'],conformance=s['conformance'],evidence_mode=s['evidenceMode'],
        agent_image_digest=s['agentIntegrity']['imageDigest'],agent_digest_verified=s['agentIntegrity']['digestVerified'],
        evidence_sequence=s['evidenceSequence'],drop_count=s.get('dropCount',0),
        events_dropped_since_last_evidence=s.get('eventsDroppedSinceLastEvidence',0),monitor_epoch=s['monitorEpoch'],
        last_heartbeat=unix(s['lastHeartbeat']),hook_set_digest=s['hookSetDigest'],trust_binding=s['trustBinding'],
        authorization_state=s['authorizationState'],last_authorization_sync_unix=unix(s['lastAuthorizationSync']),
        issued_at=unix(a['issuedAt']),expires_at=unix(a['expiresAt']))
    p['behavior']={}
    for k in ('execAllowed','execDenied','fileOpenAllowed','fileOpenDenied','connectAllowed','connectDenied','deviceAccessAllowed','deviceAccessDenied'):
        p['behavior'][re.sub('([A-Z])',r'_\1',k).lower()]=b.get(k,0)
    if s.get('previousEvidenceDigest'):p['previous_evidence_digest']=s['previousEvidenceDigest']
    if s.get('lossUnknown'):p['loss_unknown']=True
    if s.get('revokedAt'):p['revoked_at_unix']=unix(s['revokedAt'])
    check(digest(p)==a['payloadDigest'] and a['keyIdentifier']==p['monitor_id'] and a['algorithm']=='ecdsa-p256-sha256','native payload')
    point=ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(),bytes.fromhex(registration['point']))
    sig=bytes.fromhex(a['signature'])
    check(len(sig)==64,'signature size')
    der=utils.encode_dss_signature(int.from_bytes(sig[:32],'big'),int.from_bytes(sig[32:],'big'))
    point.verify(der,b'RuntimeGuard/T/P256/v1\0'+canon(p),ec.ECDSA(hashes.SHA256()))
    return s
def verify_registration(row):
    att=row['attestation']
    en=row['enrollment']
    check(en['session']==att['Session'],'session')
    proof=att['Proof']
    area=raw(proof['Public'])
    check(en['session']['KeyName']=='000b'+sha(area) and area[-68:-66]==area[-34:-32]==b'\x00\x20','key name')
    check((b'\x04'+area[-66:-34]+area[-32:]).hex()==row['point'],'key substitution')
    check(sha(raw(row['recipient']))==en['session']['Recipient'],'recipient')
    ak=serialization.load_der_public_key(raw(att['AK']))
    for k,j in [('Quote','QuoteSignature'),('Certify','CertSignature')]:
        msg=raw(proof[k])
        ak.verify(raw(proof[j]),msg,padding.PKCS1v15(),hashes.SHA256())
        check(bytes.fromhex(en['challenge']) in msg,'challenge')
def audit(out):
    def records(f):return [reports.strict(b) for b in (out/f).read_bytes().splitlines()]
    stats=reports.strict((out/'finished.json').read_bytes())
    check(stats['cleanup'] and stats['blocks']==10 and stats['hardware_E10']==0 and stats['verifier']==PIN,'wrong run')
    events=records('events.jsonl')
    ids={r['id']:r for r in events}
    check(len(events)==len(ids)==188,'event identity')
    with sqlite3.connect((out/'broker.sqlite').as_uri()+'?mode=ro',uri=True) as db:
        ledger={(s,n):(lot,token,reports.strict(q),state,seq,why) for s,n,lot,token,q,state,seq,why in db.execute('select sid,n,lot,token,q,state,seq,reason from request')}
        sessions=dict(db.execute('select sid,context from session'))
    check(len(ledger)==188 and len(sessions)==38,'ledger')
    total,signatures,auxiliary,docs=0,0,0,0
    cases=Counter()
    for rec in records('signatures.jsonl'):
        if 'attestation' in rec:
            verify_registration(rec)
            origin=rec
            en=origin['enrollment']
            sid=en['session']['ID']
            check(sessions.pop(sid)==digest(en),'journal context')
            last=''
            seq=0
            cases[rec['scenario'],rec['rep']]+=1
            continue
        seq+=1
        check((origin['rep'],origin['scenario'])==(rec['rep'],rec['scenario']),'session scope')
        body=raw(rec['report'])
        s=verify_native(body,origin)
        total+=1
        check(s['evidenceSequence']==seq and s.get('previousEvidenceDigest','')==last,'chain')
        last=s['signature']['payloadDigest']
        if rec['kind']=='monitor':
            auxiliary+=1
            continue
        q=rec['q']
        lot,token,pending,state,n,why=ledger.pop((sid,q['sequence']))
        check(pending==q and token==q['nonce'] and lot==q['lot'],'request')
        if rec['signature']:
            check_companion(en,origin['point'],origin['recipient'],q,pending,body,rec['signature'],rec['pop'])
            signatures+=1
        # The lab saves the original packet before injecting six corruptions.
        case=rec['scenario']
        if case in ('valid','deny','revoked'):
            row=ids.pop(digest(q))
            check(row['verified'] and row['valid'] and row['report_seq']==seq==n and seq>lot and row['native_sha256']==sha(body),'native join')
            check(row['result']==why and row['lot']==lot and row['scenario']==case and row['rep']==rec['rep'],'attribution')
            permit=case=='valid' or lot<=3
            expected='grant' if permit else ('D.revoked' if case=='revoked' else 'T.violation')
            check(why==expected and row['delivered']==permit==row['compliant'] and state==('delivered' if permit else 'denied'),'decision')
            check(row['documents']==10*int(permit) and row['simulated_without_T']==(expected=='T.violation'),'effect')
            docs+=row['documents']
        else:
            check(state=='failed','negative consumed')
    check(not sessions and not ledger and len(ids)==8 and all(x['delivered'] is False for x in ids.values()),'orphan records')
    bad=['pcr','incomplete','different_report','wrong_recipient','allocation','bad_signature','stale','wrong_lot']
    check({x['scenario'] for x in ids.values()}==set(bad),'negative cases')
    check(cases==Counter([(x,i) for i in range(1,11) for x in ('valid','deny','revoked')]+[(x,1) for x in bad]),'case matrix')
    dist=Counter(x['result'] for x in events)
    check(dist==Counter({'grant':160,'T.violation':10,'D.revoked':10,'rejected':6,'PCR rejected':1,'incomplete rejected':1}) and docs==1600,'counts')
    check((total,signatures,auxiliary)==(248,186,60),'signed inventory')
    return dict(**stats,scope_detail='software TPM, simulated platform and effects, test keys',sessions=38,
                native_verified=total,original_companions_verified=signatures,intermediate_reports=auxiliary,
                functional_sessions=30,documents=docs,decisions=dist,negative_cases=bad)
if __name__=='__main__':print(json.dumps(audit(Path(sys.argv[1]).resolve()),sort_keys=True,indent=2))
