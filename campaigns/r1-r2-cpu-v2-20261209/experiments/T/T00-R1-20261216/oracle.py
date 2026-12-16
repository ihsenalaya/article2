"""Reconstruct the signed fields independently of the Go encoder on the lab schema."""
import json,datetime,hashlib,re
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature
def sec(s):
    return int(datetime.datetime.fromisoformat(s.replace('Z','+00:00')).timestamp())
def sha(b):
    return hashlib.sha256(b).hexdigest()
def payload(obj):
    s=obj['status']
    spec=obj['spec']
    sig=s['signature']
    b=s.get('behavior',{})
    behavior={re.sub(r'([A-Z])',r'_\1',k).lower():b.get(k,0) for k in
        ('execAllowed','execDenied','fileOpenAllowed','fileOpenDenied','connectAllowed','connectDenied','deviceAccessAllowed','deviceAccessDenied')}
    p=dict(schema_version='runtime-placement-evidence/v1',node_name=spec['nodeName'],
        policy_ref_name=spec['policyRef']['name'],policy_ref_namespace=spec['policyRef']['namespace'],
        target_ref_name=spec['targetRef']['name'],target_ref_namespace=spec['targetRef']['namespace'],
        decision_id=s['decisionID'],decision_hash=s['decisionHash'],policy_hash=s['policyHash'],
        policy_generation=s['policyGeneration'],monitor_id=s['monitorID'],pod_uid=s['podUID'],cgroup_id=s['cgroupID'],
        conformance=s['conformance'],evidence_mode=s['evidenceMode'],agent_image_digest=s['agentIntegrity']['imageDigest'],
        agent_digest_verified=s['agentIntegrity']['digestVerified'],behavior=behavior,evidence_sequence=s['evidenceSequence'],
        drop_count=s.get('dropCount',0),events_dropped_since_last_evidence=s.get('eventsDroppedSinceLastEvidence',0),
        monitor_epoch=s['monitorEpoch'],last_heartbeat=sec(s['lastHeartbeat']),hook_set_digest=s['hookSetDigest'],
        issued_at=sec(sig['issuedAt']),expires_at=sec(sig['expiresAt']))
    if 'authorizationState' in s:
        p.update(authorization_state=s['authorizationState'],last_authorization_sync_unix=sec(s['lastAuthorizationSync']))
    if 'authorizationState' in s and s.get('revokedAt'):p['revoked_at_unix']=sec(s['revokedAt'])
    if s.get('previousEvidenceDigest'):p['previous_evidence_digest']=s['previousEvidenceDigest']
    return json.dumps(p,sort_keys=True,separators=(',',':')).encode()
def valid(obj,public):
    sig=obj['status']['signature']
    raw=payload(obj)
    try:Ed25519PublicKey.from_public_bytes(bytes.fromhex(public)).verify(bytes.fromhex(sig['signature']),raw)
    except InvalidSignature:return False
    return sha(raw)==sig['payloadDigest']
