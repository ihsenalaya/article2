"""Non-destructive checks on archived evidence and the examined Git objects."""
from linkage import *
from lifecycle import incident
from plan import verify_images
from policy_s import sha
import subprocess as sp,statistics,hashlib
BASE='a044349d12a0dd84d7b282d9de7c549c7fdf7f4d'
def verify_trees():
    root=C.parents[1]
    result={}
    for path in [S/'S00-R1-20261216',Q,R,N.parent/'S00-R1-20261216',N]:
        rel=str(path.relative_to(root))
        raw=sp.check_output(['git','ls-tree','-rz',BASE,'--',rel],cwd=root)
        hashes={}
        for entry in raw.split(b'\0'):
            if not entry:continue
            meta,key=entry.split(b'\t',1)
            p=root/key.decode()
            content=p.read_bytes()
            gitid=hashlib.sha1(b'blob '+str(len(content)).encode()+b'\0'+content).hexdigest()
            require(gitid==meta.decode().split()[-1],str(p.relative_to(root)))
            hashes[key.decode()]=hashlib.sha256(content).hexdigest()
        require(hashes and len(hashes)==sum(x.is_file() for x in path.rglob('*')),'untracked or missing files')
        result[rel]=dict(files=len(hashes),file_map_sha256=hashlib.sha256(json.dumps(hashes,sort_keys=True).encode()).hexdigest())
    return result

def historical():
    items={}
    for name in ['S-049','S-054','S-063']:
        d=Q/'analysis'/name
        s=get(d/'summary.json')
        counts=Counter(c['hook_ns'] for c in csv.DictReader((d/'calls.csv').read_text().splitlines()) if c['hook_ns'])
        items[name]=dict(receipts=s['pre_receipts'],residue=s['after'],exec_minus_activation_ns=s['exec_minus_activation_ns'],
            same_timestamp={k:v for k,v in counts.items() if v>1})
    require(items['S-049']['exec_minus_activation_ns']==3560399 and not items['S-049']['receipts'],'S-049')
    require(items['S-054']['same_timestamp']=={'4225266149335':2},'S-054')
    require(items['S-063']['receipts']==9 and items['S-063']['residue']==10,'S-063')
    return items
if __name__=='__main__':
    print(json.dumps(dict(commit=BASE,git_objects=verify_trees(),critical=historical(),images=verify_images(),incident=incident()),indent=2,sort_keys=True))
