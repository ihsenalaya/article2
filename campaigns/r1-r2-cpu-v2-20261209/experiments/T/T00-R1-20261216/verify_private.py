"""Offline restricted check of original signed decision bytes. Never prints plaintext."""
from pathlib import Path
import csv,hashlib,json,sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

here=Path(__file__).resolve().parent
def sha(data):
    return hashlib.sha256(data).hexdigest()

def check(d,root):
    if not __debug__:raise RuntimeError('Assertions required')
    read=lambda name:json.loads((d/(name+'.json')).read_bytes())
    issuer=read('issuer')
    uid=read('pod-before')['uid']
    pin=bytes.fromhex(json.loads((here/'scheduler.json').read_bytes())['public_hex'])
    assert issuer['signer_sha256']==sha(pin)=='7dea644f5429bdf6fddb88f34c6eb9271c194cc5d221d642b323e0b25d7fcc35'
    sealed=(root/'vault'/(d.name+'.gcm')).read_bytes()
    assert sha(sealed)==issuer['archive_sha256']
    aad=f'{here.name}/{d.name}/{uid}'.encode()
    raw=AESGCM((root/'archive.key').read_bytes()).decrypt(sealed[:12],sealed[12:],aad)
    token=json.loads(raw)
    payload=raw.removeprefix(b'{"payload":').rsplit(b',"signature":',1)[0]
    Ed25519PublicKey.from_public_bytes(pin).verify(bytes.fromhex(token['signature']),payload)
    assert sha(payload)==issuer['payload_sha256'] and json.loads(payload)==token['payload']
    assert sha(raw)==issuer['token_sha256'] and uid==issuer['uid']==token['payload']['pod_uid']
    canonical=sha(json.dumps(token['payload'],sort_keys=True,separators=(',',':')).encode())
    spec=read('P-before')['spec']
    assert canonical==spec['derivation']['decisionHash'] and uid==spec['binding']['podUID']
    assert token['payload']['decision_version']==spec['binding']['decisionVersion']
    for phase in ['before','after']:
        assert read('D-'+phase)['token_sha256']==sha(raw)
        if phase=='after' and not read('mutation')['presented']:continue
        assert read('T-'+phase)['status']['decisionHash']==canonical
    return [d.name,sha(raw),sha(sealed),canonical,'verified']

if __name__=='__main__':
    writer=csv.writer(sys.stdout,lineterminator='\n')
    writer.writerow(['slot','token_sha256','archive_sha256','decision_hash','Ed25519'])
    for group,n in [('calibration',3),('records',30)]:
        dirs=sorted(d for d in (here/group).iterdir() if d.is_dir())
        assert len(dirs)==n
        for d in dirs:writer.writerow(check(d,Path(sys.argv[1])))
