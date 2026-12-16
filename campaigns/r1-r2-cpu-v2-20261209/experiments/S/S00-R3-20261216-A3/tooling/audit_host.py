"""Private host helper. Refuse drift. Restore the exact original bytes on exit or expiry."""
import hashlib,sys,os,base64,json,shutil,subprocess
from pathlib import Path
src=Path('/etc/kubernetes/manifests/kube-apiserver.yaml')
d=Path('/etc/kubernetes/rg-sc09-s00-r3-a3')
old=d/'original';new=d/'audit'
def digest(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def swap(want,target):
    assert src.is_file() and not src.is_symlink() and digest(src)==digest(want)
    tmp=d/'swap'
    shutil.copy2(target,tmp)
    assert tmp.stat().st_dev==src.stat().st_dev and digest(src)==digest(want)
    os.replace(tmp,src)
    assert digest(src)==digest(target)
if __name__=='__main__':
    os.umask(0o077)
    assert __debug__ and os.geteuid()==0
    if sys.argv[1]=='install':
        cfg=json.loads(sys.stdin.buffer.read())
        assert digest(src)==cfg['initial'] and not d.exists()
        d.mkdir(mode=0o700)
        shutil.copy2(src,old)
        new.write_bytes(base64.b64decode(cfg['manifest']))
        (d/'policy.json').write_text(json.dumps(cfg['policy']))
        (d/'events').mkdir(mode=0o700)
        shutil.copy2(__file__,d/'rollback.py')
        subprocess.run(['systemd-run','--unit=rg-sc09-restore-s00-r3-a3','--on-active=76min','/usr/bin/python3','-B',str(d/'rollback.py'),'restore'],check=True)
        swap(old,new)
    elif sys.argv[1]=='restore':
        if digest(src)!=digest(old):swap(new,old)
        assert digest(src)==digest(old)
    else:raise ValueError('invalid phase')
    print(digest(src))
