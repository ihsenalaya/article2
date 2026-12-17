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
    """One sealed batch: every token decrypts, matches its public hash, is signed by the pinned issuer key and names this Pod, in the order of the public rows."""
    rows=[json.loads(x) for x in (path/issue_name).read_bytes().splitlines() if x.strip()]
    label=issue_name[len('issuer-'):-len('.jsonl')]
    pin=bytes.fromhex(load(root/'scheduler.json')['public_hex'])
    raw=(secret/'vault'/('%s-%s.gcm'%(path.name,label))).read_bytes()
    uid=rows[0]['uid']
    assert all(r['batch_sha256']==sha(raw) and r['uid']==uid for r in rows)
    aad='/'.join([root.name,path.name,uid,label]).encode()
    tokens=json.loads(AESGCM((secret/'archive.key').read_bytes()).decrypt(raw[:12],raw[12:],aad))
    assert len(tokens)==len(rows)
    for t,r in zip(tokens,rows):
        assert sha(t.encode())==r['token_sha256']
        obj=json.loads(t)
        body=t.encode().removeprefix(b'{"payload":').rsplit(b',"signature":',1)[0]
        Ed25519PublicKey.from_public_bytes(pin).verify(bytes.fromhex(obj['signature']),body)
        assert sha(body)==r['payload_sha256'] and uid==obj['payload']['pod_uid'] and obj['payload']['decision_version']==r['version']
    return dict(slot=path.name,batch=label,decisions=len(rows),verified=True,uid=uid)
def inspect(path,secret):
    """Every batch of one slot: all signed decisions must verify, and at least one must exist."""
    found=[inspect_one(path,secret,p.name) for p in sorted(path.glob('issuer-L*.jsonl'))]
    assert found
    return dict(slot=path.name,verified=all(f['verified'] for f in found),batches=len(found),decisions=sum(f['decisions'] for f in found),uid=found[0]['uid'])
if __name__=='__main__':
    records=[]
    for group in ('controls','calibration','records'):
        for p in sorted((root/group).glob('*/issuer-L0-1.jsonl')):
            records.append(dict(group=group,**inspect(p.parent,Path(sys.argv[1]))))
    print(json.dumps(records,indent=2))
