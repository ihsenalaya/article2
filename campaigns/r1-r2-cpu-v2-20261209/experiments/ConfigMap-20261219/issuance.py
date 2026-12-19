"""Custodian-only verification of the signed decisions for completed positive batches.
The only output is an aggregate count. No token, key or decrypted record is exported.
"""
import argparse
import gzip
import json
import hashlib
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

def require(test):
    if not test:
        raise ValueError('inconsistent signed placement evidence')

def load(f):
    b = f.read_bytes()
    return json.loads(gzip.decompress(b) if f.suffix=='.gz' else b)

def sha(b):
    return hashlib.sha256(b).hexdigest()

def canonical(o):
    return json.dumps(o,sort_keys=True,separators=(',',':'),allow_nan=False).encode()

def verify(root, private, reference, interrupted=False):
    public=bytes.fromhex(load(reference)['scheduler_public'])
    require(sha(public)=='7dea644f5429bdf6fddb88f34c6eb9271c194cc5d221d642b323e0b25d7fcc35')
    signer=Ed25519PublicKey.from_public_bytes(public)
    totals={'pilot':0,'study':0}
    seen=set()
    folder_root=root/('interrupted' if interrupted else 'sessions')
    for path in sorted(folder_root.glob('*/attempts/*/result.json')):
        r=load(path)
        if r['status']!='complete':
            continue
        folder=path.parent
        request=load(folder/'plan.json')
        archive=private/folder.parent.parent.name
        namespace=request['namespace']
        edges=['first','second'] if request['kind'] in ('same','move') else ['first']
        files=sorted(folder.glob('*-issuer.json.gz'))
        require(len(files)==len(edges))
        for side in edges:
            rows=load(folder/(side+'-issuer.json.gz'))
            recorded=load(folder/(side+'.json.gz'))
            require(rows==recorded['issued'] and set(rows)==set(request['names']))
            digests={row['encrypted_archive'] for row in rows.values()}
            require(len(digests)==1)
            digest=digests.pop()
            require(len(digest)==64 and all(v in '0123456789abcdef' for v in digest))
            b=(archive/(digest+'.gcm')).read_bytes()
            require(sha(b)==digest)
            vault=AESGCM((archive/'archive.key').read_bytes())
            docs=json.loads(vault.decrypt(b[:12],b[12:],namespace.encode()))
            require(set(docs)==set(rows))
            for n,row in rows.items():
                meta=docs[n]['metadata']
                wire=meta['annotations']['ai.sovereign.io/placement-token']
                require(sha(wire.encode())==row['sha256'] and row['sha256'] not in seen)
                seen.add(row['sha256'])
                obj=json.loads(wire)
                body=json.dumps(obj['payload'],separators=(',',':')).encode('ascii')
                signer.verify(bytes.fromhex(obj['signature']),body)
                p=obj['payload']
                require(meta['namespace']==namespace and meta['name']==row['obj']['metadata']['name'])
                require(p['decision_id']==namespace+'/'+meta['name'] and p['node_identity']==request[side])
                require(p['pod_uid']==row['pod_uid']==recorded['pods'][n]['metadata']['uid'])
                require(sha(canonical(obj))==row['canonical_sha256'] and sha(canonical(p))==row['payload_sha256'])
                require(p['issued_at']<p['expires_at'] and p['decision_epoch']==1 and p['decision_version']==1)
                totals[request['phase']]+=1
    require(sum(totals.values())>0)
    return totals

if __name__=='__main__':
    args=argparse.ArgumentParser(description=__doc__)
    args.add_argument('study',type=Path)
    args.add_argument('private',type=Path)
    args.add_argument('reference',type=Path)
    args.add_argument('--interrupted',action='store_true')
    opt=args.parse_args()
    print(json.dumps(verify(opt.study,opt.private,opt.reference,opt.interrupted),sort_keys=True))
