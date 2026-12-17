"""Custodian-side signature verification from private authenticated archives.
Never print or export placement tokens or encryption keys.
"""
import base64,hashlib,json,sys
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from binding import digest
root=Path(__file__).resolve().parent
def sha(data):return hashlib.sha256(data).hexdigest()
def load(p):return json.loads(p.read_bytes())
def inspect_one(path,secret,issue_name):
    issue=load(path/issue_name)
    uid=issue['uid']
    g='g%02d'%issue['generation']
    assert issue_name=='issuer-%s.json'%g
    pin=bytes.fromhex(load(root/'scheduler.json')['public_hex'])
    assert sha(pin)==issue['signer_sha256']
    raw=(secret/'vault'/('%s-%s.gcm'%(path.name,g))).read_bytes()
    assert sha(raw)==issue['archive_sha256']
    aad='/'.join([root.name,path.name,uid,g]).encode()
    message=AESGCM((secret/'archive.key').read_bytes()).decrypt(raw[:12],raw[12:],aad)
    assert sha(message)==issue['token_sha256']
    obj=json.loads(message)
    body=message.removeprefix(b'{"payload":').rsplit(b',"signature":',1)[0]
    Ed25519PublicKey.from_public_bytes(pin).verify(bytes.fromhex(obj['signature']),body)
    assert sha(body)==issue['payload_sha256'] and uid==obj['payload']['pod_uid']
    assert obj['payload']['decision_version']==issue['generation']
    if (path/('P-%s.json'%g)).exists():
        assert digest(obj['payload'])==load(path/('P-%s.json'%g))['spec']['derivation']['decisionHash']
    return dict(slot=path.name,generation=issue['generation'],verified=True,uid=uid,payload_sha256=sha(body))
def inspect(path,secret):
    """Every generation of one slot: all signed decisions must verify, and at least one must exist."""
    found=[inspect_one(path,secret,p.name) for p in sorted(path.glob('issuer-g[0-9][0-9].json'))]
    assert found
    return dict(slot=path.name,verified=all(f['verified'] for f in found),generations=len(found),uid=found[0]['uid'],payload_sha256=[f['payload_sha256'] for f in found])
if __name__=='__main__':
    records=[]
    for group in ('controls','calibration','records'):
        for p in sorted((root/group).glob('*/issuer-g01.json')):
            records.append(dict(group=group,**inspect(p.parent,Path(sys.argv[1]))))
    print(json.dumps(records,indent=2))
