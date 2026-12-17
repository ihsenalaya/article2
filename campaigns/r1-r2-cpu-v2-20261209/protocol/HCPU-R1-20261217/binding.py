"""Offline consistency checks on an E10 candidate envelope. No key delivery.

The native signed evidence must remain byte-exact. Its separate ECDSA
countersignature is a design candidate, not an attestation verification
implementation. It cannot certify the native signer or authorize a GPU run.
"""
from common import check,verify_ec,digest,load,hashlib,ec
from pathlib import Path
import tempfile,subprocess,json
FIELDS=('session','challenge','uid','node','cgroup','generation','d_hash','p_hash',
        't_pub','recipient','gpu_uuid','device_assignment','snp_report','quote',
        'ak_certificate','t_certificate','pcr_policy','nvidia_report','image','model')
def sha256(data):return hashlib.sha256(data).hexdigest()
def native(binary,binary_sha,public_key_hex,evidence,policy):
    """Run only an independently pinned binary. Do not mask negative verdicts."""
    check(sha256(Path(binary).read_bytes())==binary_sha,'verifier drift')
    check(len(public_key_hex)==64 and len(bytes.fromhex(public_key_hex))==32,'Ed25519 pin')
    with tempfile.TemporaryDirectory() as td:
        t,p=Path(td)/'e.json',Path(td)/'p.json'
        t.write_bytes(evidence);p.write_bytes(policy)
        proc=subprocess.run([str(Path(binary).resolve()),'--evidence-file',str(t),'--policy-file',str(p),
            '--public-key-hex',public_key_hex,'--max-age','15s','--max-authorization-age','15s'],
            capture_output=True,timeout=15)
        result=json.loads(proc.stdout)
        for k in ('valid','authorized_and_compliant'):check(type(result[k]) is bool,'missing verdict')
        check(proc.returncode==0 or not (result['valid'] and result['authorized_and_compliant']),'verifier failed')
        return dict(rc=proc.returncode,evidence_sha256=sha256(evidence),policy_sha256=sha256(policy),result=result)
def payload(context,query,raw_t):
    check(set(context)==set(FIELDS) and all(context.values()),'incomplete context')
    check(type(context['generation']) is int and context['generation']>0 and
          type(context['cgroup']) is int and context['cgroup']>0,'identity')
    check(query['session']==context['session'] and query['nonce']!=context['challenge'],'challenge scope')
    check(type(query['lot']) is int and 1<=query['lot']<=10 and type(query['sequence']) is int
          and query['sequence']>0 and query['nonce'],'batch')
    return dict(schema='rg-h100-candidate-v1',context=context,request_sha256=digest(query),t_sha256=sha256(raw_t))
def reconcile(pinned,query,raw_t,signature,verifier_report,expected_sequence,used_nonces):
    # 'pinned' must come from the external verifier, never from the requesting Pod.
    check(query['nonce'] not in used_nonces and query['sequence']==expected_sequence,'sequence')
    k=load(pinned['t_pub'])
    check(isinstance(k,ec.EllipticCurvePublicKey) and k.curve.name=='secp256r1','candidate curve')
    body=payload(pinned,query,raw_t)
    verify_ec(pinned['t_pub'],body,signature)
    check(verifier_report['evidence_sha256']==body['t_sha256'],'native evidence')
    v=verifier_report['result']
    check(type(v['valid']) is bool and type(v['authorized_and_compliant']) is bool,'native flags')
    used_nonces.add(query['nonce'])
    return dict(binding_consistent=True,valid=v['valid'],authorized_and_compliant=v['authorized_and_compliant'],
        native_positive=v['valid'] and v['authorized_and_compliant'] and verifier_report['rc']==0,
        hardware_verified=False,may_release=False)
