"""Verify the three scoped trees as bytes. Never modifies an existing manifest."""
import hashlib,sys,subprocess
from pathlib import Path
src=Path(__file__).resolve().parent
campaign=src.parents[1]
trial=src.name
exp=campaign/'experiments'/'HCPU'/trial
review=campaign/'review'/'HCPU'/trial
seal=review/'SHA256SUMS'
def inventory():
    files=[]
    for base in (src,exp,review):
        for f in base.rglob('*'):
            if not f.is_file() or f==seal or '__pycache__' in f.parts:continue
            if f.is_symlink() or f.suffix in ('.key','.pem','.safetensors','.part','.env','.crt','.exe'):
                raise ValueError(f.name)
            files.append(f)
    return ''.join(hashlib.sha256(f.read_bytes()).hexdigest()+'  '+f.relative_to(campaign).as_posix()+'\n'
                   for f in sorted(files,key=lambda p:p.relative_to(campaign).as_posix())).encode()
def verify():
    expected=inventory()
    if seal.read_bytes()!=expected:raise ValueError('Inventory differs from SHA256SUMS')
    print(len(expected.splitlines()),'files verified',hashlib.sha256(expected).hexdigest(),flush=True)
if __name__=='__main__':
    if sys.argv[1:]==['--create']:
        with seal.open('xb') as f:f.write(inventory())
    else:
        verify()
        for prog,args in [('review.py',[exp/'kind']),('test_replay.py',[])]:
            subprocess.run([sys.executable,'-B',str(src/prog),*map(str,args)],check=True)
        verify()
