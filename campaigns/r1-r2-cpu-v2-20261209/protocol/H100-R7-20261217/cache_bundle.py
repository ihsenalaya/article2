"""Fresh R5 input inventory from the local content store. No external registry fallback."""
from pathlib import Path
import contextlib, hashlib, json, os, re, stat, sys
from unittest.mock import patch

def need(ok):
    if not ok:
        raise ValueError("unverified local cache")

@contextlib.contextmanager
def local(store, kind, digest):
    need(kind in ("blobs","manifests") and re.fullmatch(r"sha256:[0-9a-f]{64}",digest))
    store=Path(store)
    path=store/digest[7:]
    need(path.is_absolute() and path.resolve()==path)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        initial=os.fstat(fd)
        need(stat.S_ISREG(initial.st_mode))
        yield f
        current=path.lstat()
        for key in ("st_dev","st_ino","st_size","st_ctime_ns"):
            need(getattr(initial,key)==getattr(current,key))

def bundle(pilot, model, store, out):
    os.umask(0o077)
    pilot=Path(pilot).resolve(strict=True)
    need(hashlib.sha256((pilot/"run.py").read_bytes()).hexdigest()=="31a053412997eb6c9d26a3aa012f99f8e8df637dc62d1dfe655b6ed1c154b203")
    need(hashlib.sha256((pilot/"SHA256SUMS").read_bytes()).hexdigest()==INDEX)
    sys.path.insert(0,str(pilot))
    import run
    need(Path(run.__file__).resolve()==pilot/"run.py")
    rel=run.load()
    need(not out.exists() and out.is_absolute() and out.resolve()==out)
    need(not any(out.is_relative_to(x.resolve()) for x in (store,model,pilot)))
    with patch.object(rel.image_scan,"remote",lambda where,digest:local(store,where,digest)):
        rel.bundle(model,out)
    result=json.loads((out/rel.HERE.name/"verified-inputs/stack.json").read_bytes())
    need(result==rel.lock(json.loads((out/"inventory.json").read_bytes())))
    print(json.dumps(dict(model=rel.strict_load((out/"model-check.json").read_bytes()),
                          stack=result,may_release=False,may_start=False),sort_keys=True))

INDEX="8381c999b46eb8eac464ae4073af2915f0d582f50a95e0ffe6273405def3af7b"
if __name__=="__main__":
    bundle(*map(Path,sys.argv[1:]))
