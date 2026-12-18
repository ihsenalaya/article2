"""Custodian-only verification of the private E9 decision batches.

No deployment credential, token, private key or decrypted payload is exported.
Public readers can replay the signed reports without this step.
"""
import argparse, csv, hashlib, json, re, tarfile
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from decisions import ANNOTATION,requests
from replay import check,digest,get

def inspect(directory,private,verified=None):
    pre=get(directory.parent/'preflight.json')
    public=Ed25519PublicKey.from_public_bytes(bytes.fromhex(pre['scheduler_public']))
    slot=get(directory/'slot.json')
    result=get(directory/'result.json')
    vault=AESGCM((private/'archive.key').read_bytes())
    issued,ack,created,cri={},{},{},{}
    batches=0
    check(digest((directory/'raw.tar.gz').read_bytes())==get(directory/'manifest.json')['sha256'],'archive digest')
    with tarfile.open(directory/'raw.tar.gz') as tar:
        for line in tar.extractfile('pilot.jsonl'):
            row=json.loads(line)
            kind=row['kind']
            if kind=='created':
                check(row['name'] not in created,'duplicate creation')
                created[row['name']]=row['uid']
            if kind=='sandbox':
                for name,x in row['sandboxes'].items():
                    check(x['uid']==created[name] and row['node']==slot['names'][name] and
                          x['state']=='SANDBOX_READY' and name not in cri and (name,1) not in issued,'CRI state')
                    cri[name]=x['id']
            if kind=='batch':
                batches+=1
                sha=row['sha256']
                check(re.fullmatch('[a-f0-9]{64}',sha),'sha')
                data=(private/(sha+'.gcm')).read_bytes()
                check(digest(data)==sha,'ciphertext')
                docs=json.loads(vault.decrypt(data[:12],data[12:],directory.name.encode()))
                for (name,uid,version),doc in zip(row['items'],docs,strict=True):
                    check(uid==created[name] and (name,version) not in issued,'version identity')
                    meta=doc['metadata']
                    check(meta['name']==name and meta['namespace']==slot['namespace'],'identity')
                    wire=meta['annotations'][ANNOTATION]
                    token=json.loads(wire)
                    p=token['payload']
                    body=json.dumps(p,separators=(',',':')).encode('ascii')
                    public.verify(bytes.fromhex(token['signature']),body)
                    check(p['decision_id']==slot['namespace']+'/'+name and p['pod_uid']==uid and
                          p['node_identity']==slot['names'][name] and p['decision_version']==version and
                          p['decision_epoch']==1 and p['runtime_class']=='rgstartup' and p['image_digest']==slot['image']
                          and p['expires_at']>p['issued_at'],'signed fields')
                    check(all(p[k]==v for k,v in requests(version,slot['rules']).items()),'signed policy inputs')
                    if verified is not None:verified(p)
                    canonical=json.dumps(token,sort_keys=True,separators=(',',':')).encode()
                    issued[name,version]=digest(wire.encode()),digest(canonical)
            if kind in ('initial','update'):
                tag=(row['name'],row['version'])
                check(tag not in ack and issued[tag]==(row['token_sha256'],row['token_hash']),'request digest')
                ack[tag]=row['status']
    if result['status']=='ok':
        check(len(issued)==slot['pods']+round(slot['duration_s']*slot['updates']) and
              len(ack)==len(issued) and set(created)==set(slot['names']),'issuer coverage')
        if cri:check(set(cri)==set(created) and len(set(cri.values()))==len(cri),'CRI coverage')
    return dict(session=directory.parent.name,attempt=directory.name,slot=slot['slot'],
        pilot=int(slot['pilot']),status=result['status'],created=len(created),ready_sandboxes_checked=len(cri),
        batches=batches,verified_decisions=len(issued),matched_responses=len(ack),
        accepted=sum(200<=v<300 for v in ack.values()),no_response=len(issued)-len(ack))

def run(root,private,dest):
    with dest.open('x',encoding='utf8',newline='') as stream:
        writer=None
        for path in sorted((root/'sessions').glob('*/*/result.json')):
            rec=inspect(path.parent,private/path.parent.parent.name)
            if writer is None:
                writer=csv.DictWriter(stream,fieldnames=rec.keys(),lineterminator='\n')
                writer.writeheader()
            writer.writerow(rec)
if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ['root','private','dest']:parser.add_argument(name,type=Path)
    args=parser.parse_args()
    run(args.root,args.private,args.dest)
