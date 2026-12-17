"""Copy only public lab fields into a new local directory. Does not publish."""
from common import Path,check,load,json,hashlib
import re,sys
def inspect(x):
    if isinstance(x,list):
        for v in x:inspect(v)
    if isinstance(x,dict):
        for k,v in x.items():
            check(k.lower() not in {'text','source_id','wrapped','narrative','data','complaint','password','token',
                'secret','private','private_key','tls.key','kubeconfig','dek','access_token'},'sensitive field')
            if k in ('key','recipient','t_pub','t_key'):load(v)
            inspect(v)
    if isinstance(x,str):
        check(not re.search(r'PRIVATE KEY|Bearer |[A-Z]:\\Users|vault:v1:|openbao:v1:',x,re.I),'private string')
def extract(folder,target):
    files={'image.json','reserved.json','done.json','batches.json','pods.json','resilience.json','closure.json','final-pods.json'}
    files.update(r+'.jsonl' for r in 'kbs verifier witness issuer work opa bao'.split())
    files.update('recreate-%02d.json'%i for i in range(10))
    files.update(prefix+'-%02d.json'%i for i in range(10) for prefix in ('issued','error'))
    target.mkdir(exist_ok=False,parents=True)
    for name in sorted(files):
        src=folder/name
        if not src.is_file():continue
        check(not src.is_symlink(),'symlink')
        data=src.read_bytes()
        if name=='bao.jsonl':
            public=[v for v in data.splitlines(keepends=True) if v.startswith(b'{')]
            check(json.loads(public[0])==dict(event='ready',role='bao'),'bao ready')
            if data!=b''.join(public):
                (target/'bao-private.sha256').write_bytes((hashlib.sha256(data).hexdigest()+'\n').encode())
                data=b''.join(public)
        if name.endswith('.jsonl'):
            for line in data.splitlines():inspect(json.loads(line))
        else:inspect(json.loads(data))
        (target/name).write_bytes(data)
if __name__=='__main__':extract(*map(Path,sys.argv[1:]))
