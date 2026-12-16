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
def inspect(path,secret):
    issue=load(path/'issuer.json')
    uid=issue['uid']
    pin=bytes.fromhex(load(root/'scheduler.json')['public_hex'])
    assert sha(pin)==issue['signer_sha256']
    raw=(secret/'vault'/(path.name+'.gcm')).read_bytes()
    assert sha(raw)==issue['archive_sha256']
    aad='/'.join([root.name,path.name,uid]).encode()
    message=AESGCM((secret/'archive.key').read_bytes()).decrypt(raw[:12],raw[12:],aad)
    assert sha(message)==issue['token_sha256']
    obj=json.loads(message)
    body=message.removeprefix(b'{"payload":').rsplit(b',"signature":',1)[0]
    Ed25519PublicKey.from_public_bytes(pin).verify(bytes.fromhex(obj['signature']),body)
    assert sha(body)==issue['payload_sha256'] and uid==obj['payload']['pod_uid']
    if (path/'P-active.json').exists():
        assert digest(obj['payload'])==load(path/'P-active.json')['spec']['derivation']['decisionHash']
    return dict(slot=path.name,verified=True,uid=uid,payload_sha256=sha(body))
if __name__=='__main__':
    records=[]
    for group in ('controls','calibration','records'):
        for p in sorted((root/group).glob('*/issuer.json')):
            records.append(dict(group=group,**inspect(p.parent,Path(sys.argv[1]))))
    print(json.dumps(records,indent=2))
